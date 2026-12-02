//! Initialized verification policy, raw snapshots and adapter publication phases.
//!
//! Adapter models remain physical database projections. Secondary-only values
//! carry the actual admitted data, including an absent primary ID.

use crate::{
    AuthContext, AuthError, AuthResult, AuthSchema, AuthVerification, CreateVerification,
    UpdateVerification,
    config::{DatabaseIdStrategy, VerificationConfig},
    field_policy::{AdapterFieldStorage, FieldValues, SessionAdapterFields},
    store::{AuthStore, AuthTransaction, CacheAdapter},
    utils::{
        javascript::{number_from_i64, string_to_number},
        json::{self, JsValue},
    },
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use indexmap::IndexMap;
use sha2::{Digest, Sha256};
use std::{any::Any, borrow::Cow, fmt, sync::Arc};

/// Application-owned asynchronous identifier transform. Errors stop the
/// operation before any cache or database mutation.
#[async_trait]
pub trait VerificationIdentifierHasher: Send + Sync {
    async fn hash(&self, identifier: &str) -> AuthResult<String>;
}

#[derive(Clone, Default)]
pub enum VerificationIdentifierStrategy {
    #[default]
    Plain,
    Hashed,
    Custom(Arc<dyn VerificationIdentifierHasher>),
}
impl fmt::Debug for VerificationIdentifierStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain => "Plain",
            Self::Hashed => "Hashed",
            Self::Custom(_) => "Custom",
        })
    }
}
impl VerificationIdentifierStrategy {
    async fn process(&self, identifier: &str) -> AuthResult<String> {
        match self {
            Self::Plain => Ok(identifier.to_owned()),
            Self::Hashed => Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(identifier.as_bytes()))),
            Self::Custom(hasher) => hasher.hash(identifier).await,
        }
    }
}

/// Prefix overrides have JavaScript Object.entries order: integer keys first
/// in numeric order, then other keys in their registered insertion order.
#[derive(Clone, Debug, Default)]
pub struct VerificationIdentifierPolicy {
    pub default: VerificationIdentifierStrategy,
    pub overrides: IndexMap<String, VerificationIdentifierStrategy>,
}
impl VerificationIdentifierPolicy {
    fn strategy(&self, identifier: &str) -> &VerificationIdentifierStrategy {
        let integer_key = |key: &str| {
            key.parse::<u32>()
                .ok()
                .filter(|number| *number != u32::MAX && number.to_string() == key)
        };
        let mut integers: Vec<_> = self
            .overrides
            .iter()
            .filter_map(|(key, value)| integer_key(key).map(|number| (number, key, value)))
            .collect();
        integers.sort_by_key(|entry| entry.0);
        for (_, key, value) in integers {
            if identifier.starts_with(key) {
                return value;
            }
        }
        self.overrides
            .iter()
            .find(|(key, _)| integer_key(key).is_none() && identifier.starts_with(key.as_str()))
            .map_or(&self.default, |(_, value)| value)
    }
}

/// Trusted creation candidate supplied to adapter hooks before persistence.
/// Dates and an explicitly supplied primary ID survive hook transformations.
#[derive(Clone, Debug)]
pub struct VerificationCreation {
    pub additional_fields: FieldValues,
    pub id: Option<String>,
    pub identifier: String,
    pub value: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
impl From<CreateVerification> for VerificationCreation {
    fn from(data: CreateVerification) -> Self {
        let now = Utc::now();
        Self {
            additional_fields: FieldValues::new(),
            id: None,
            identifier: data.identifier,
            value: data.value,
            expires_at: data.expires_at,
            created_at: now,
            updated_at: now,
        }
    }
}
impl VerificationCreation {
    #[must_use]
    pub fn data(&self) -> CreateVerification {
        CreateVerification {
            identifier: self.identifier.clone(),
            value: self.value.clone(),
            expires_at: self.expires_at,
        }
    }
    #[must_use]
    pub fn snapshot(&self) -> VerificationSnapshot {
        let mut fields = self.additional_fields.update_own_properties();
        fields.retain(|name, _| !verification_core_field(name.as_str()));
        if let Some(id) = &self.id {
            _ = fields.insert("id".into(), JsValue::String(id.clone().into()));
        }
        for (key, value) in [
            ("identifier", self.identifier.clone()),
            ("value", self.value.clone()),
            ("expiresAt", date_json(self.expires_at)),
            ("createdAt", date_json(self.created_at)),
            ("updatedAt", date_json(self.updated_at)),
        ] {
            _ = fields.insert(key.into(), JsValue::String(value.into()));
        }
        VerificationSnapshot {
            data: JsValue::Object(fields),
            expiry: Some(self.expires_at.timestamp_millis()),
            physical_expiry: None,
            original_model: None,
        }
    }
}

/// Actual verification data, without manufacturing a database model or ID.
/// Cached find preserves every truthy JSON value and safeJSONParse's ISO date
/// reviver. Consume separately hydrates expiresAt before its liveness gate.
#[derive(Clone)]
pub struct VerificationSnapshot {
    data: JsValue,
    expiry: Option<i64>,
    physical_expiry: Option<DateTime<Utc>>,
    original_model: Option<Arc<dyn Any + Send + Sync>>,
}

pub(crate) type VerificationCreatedObserver = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct VerificationCreatedObservers(pub(crate) Vec<VerificationCreatedObserver>);
impl fmt::Debug for VerificationSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationSnapshot")
            .field("data", &self.data)
            .field("physical", &self.original_model.is_some())
            .finish_non_exhaustive()
    }
}
impl VerificationSnapshot {
    #[must_use]
    pub fn from_model<T: AuthVerification + Clone + Send + Sync + 'static>(model: &T) -> Self {
        let creation = VerificationCreation {
            additional_fields: Default::default(),
            id: Some(model.id().into_owned()),
            identifier: model.identifier().to_owned(),
            value: model.value().to_owned(),
            expires_at: model.expires_at(),
            created_at: model.created_at(),
            updated_at: model.updated_at(),
        };
        let mut snapshot = creation.snapshot();
        snapshot.physical_expiry = Some(model.expires_at());
        snapshot.original_model = Some(Arc::new(model.clone()));
        snapshot
    }

    /// Project declared fields from the actual physical model before publication or return.
    pub async fn from_adapter_model<T: AuthVerification>(
        model: &T,
        config: &VerificationConfig,
        storage: Option<AdapterFieldStorage>,
    ) -> AuthResult<Self> {
        let mut snapshot = Self::from_model(model);
        if config.additional_fields.is_empty() {
            return Ok(snapshot);
        }
        let storage = storage.ok_or_else(|| {
            AuthError::not_implemented("Verification fields are unsupported by this store")
        })?;
        let policy = config.adapter_fields();
        let physical = if storage.native_json {
            model.additional_js_fields()?
        } else {
            model.adapter_js_fields(&policy.exact_json_fields())?
        };
        snapshot.project_fields(physical, &policy, storage).await?;
        Ok(snapshot)
    }

    /// Apply verification output policies to fields obtained from physical columns.
    pub async fn project_physical_fields(
        &mut self,
        fields: crate::utils::json::JsObject,
        config: &VerificationConfig,
        storage: AdapterFieldStorage,
    ) -> AuthResult<()> {
        self.project_fields(fields, &config.adapter_fields(), storage)
            .await
    }

    pub(crate) async fn project_fields(
        &mut self,
        mut physical: crate::utils::json::JsObject,
        policy: &SessionAdapterFields,
        storage: AdapterFieldStorage,
    ) -> AuthResult<()> {
        if !storage.native_booleans {
            for value in physical.values_mut() {
                if let JsValue::Bool(boolean) = value {
                    *value = JsValue::Number(f64::from(u8::from(*boolean)));
                }
            }
        }
        let fields = policy.output_with_storage(physical, storage).await?;
        if let JsValue::Object(data) = &mut self.data {
            data.extend(fields.values().clone());
        }
        Ok(())
    }
    #[must_use]
    pub fn data(&self) -> &JsValue {
        &self.data
    }
    #[must_use]
    pub fn original_model<T: Any>(&self) -> Option<&T> {
        self.original_model.as_ref()?.downcast_ref()
    }
    /// An absent ID is a real secondary-only snapshot, not a synthetic ID.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.data.get("id").and_then(JsValue::as_str)
    }
    pub fn identifier(&self) -> AuthResult<&str> {
        self.text("identifier")
    }
    pub fn value(&self) -> AuthResult<&str> {
        self.text("value")
    }
    fn text(&self, key: &str) -> AuthResult<&str> {
        self.data
            .get(key)
            .and_then(JsValue::as_str)
            .ok_or_else(|| AuthError::internal(format!("verification {key} is not a string")))
    }
    pub fn expires_at(&self) -> AuthResult<DateTime<Utc>> {
        if let Some(expiry) = self.physical_expiry {
            return Ok(expiry);
        }
        let millis = self
            .expiry
            .or_else(|| date_value(self.data.get("expiresAt")))
            .ok_or_else(|| AuthError::internal("verification expiry is not a valid date"))?;
        DateTime::from_timestamp_millis(millis).ok_or_else(|| {
            AuthError::NotImplemented(
                "The verification expiry is outside the physical model date range".into(),
            )
        })
    }
    /// Source compares the actual cached field to a Date. ISO-Z values were
    /// revived; other strings retain their numeric relational coercion.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        let expiry = self
            .expiry
            .map_or_else(|| number(self.data.get("expiresAt")), number_from_i64);
        expiry < number_from_i64(Utc::now().timestamp_millis())
    }
    fn cached(raw: &str) -> Option<Self> {
        let mut data = json::parse_value(raw).ok()?;
        if !data.is_truthy() {
            return None;
        }
        let expiry = data
            .get("expiresAt")
            .and_then(JsValue::as_str)
            .and_then(crate::utils::datetime::parse_json_date)
            .map(|date| date.timestamp_millis());
        json::normalize_json_dates(&mut data);
        Some(Self {
            data,
            expiry,
            physical_expiry: None,
            original_model: None,
        })
    }
    fn hydrate(mut self) -> Option<Self> {
        let expiry = self
            .expiry
            .or_else(|| date_value(self.data.get("expiresAt")))?;
        self.expiry = Some(expiry);
        if let JsValue::Object(fields) = &mut self.data {
            _ = fields.insert(
                "expiresAt".into(),
                JsValue::String(crate::utils::datetime::json_date_millis(expiry).into()),
            );
        }
        Some(self)
    }
}

impl VerificationConfig {
    pub(crate) fn adapter_fields(&self) -> SessionAdapterFields {
        SessionAdapterFields(Arc::new(
            self.additional_fields
                .iter()
                .filter(|(name, _)| !verification_core_field(Some(name)))
                .map(|(name, field)| (name.clone(), field.clone()))
                .collect(),
        ))
    }

    /// Use the policy retained by an initialized verification service when present.
    #[must_use]
    pub fn adapter_config_for(&self, fields: &FieldValues) -> Cow<'_, Self> {
        match fields.adapter_policy() {
            Some(policy) => Cow::Owned(Self {
                additional_fields: policy.clone(),
                ..self.clone()
            }),
            None => Cow::Borrowed(self),
        }
    }

    /// Carry the initialized adapter policy through a verification write.
    pub fn attach_adapter_policy(&self, fields: &mut FieldValues, create: bool) {
        if !self.additional_fields.is_empty() {
            self.adapter_fields().attach(fields, create);
        }
    }

    /// Prepare only declared physical fields after the verification before-hooks run.
    pub async fn prepare_additional_fields(
        &self,
        mut values: FieldValues,
        create: bool,
        storage: AdapterFieldStorage,
    ) -> AuthResult<FieldValues> {
        let config = self.adapter_config_for(&values);
        if !config.additional_fields.is_empty() {
            let policy = config.adapter_fields();
            values.retain(|name, _| policy.0.contains_key(name));
            policy.attach(&mut values, create);
            values
                .apply_adapter_transforms_with_storage(storage)
                .await?;
        } else {
            values.clear();
        }
        Ok(values)
    }
}

impl UpdateVerification {
    /// Merge the changes made by a before-update hook to the original patch.
    pub fn merge_hook_patch(&mut self, original: &Self, hook: Self) {
        if hook.value != original.value && hook.value.is_some() {
            self.value = hook.value;
        }
        if hook.expires_at != original.expires_at && hook.expires_at.is_some() {
            self.expires_at = hook.expires_at;
        }
        self.additional_fields.extend(
            hook.additional_fields
                .into_iter()
                .filter(|(name, value)| original.additional_fields.get(name) != Some(value)),
        );
    }
}

fn verification_core_field(name: Option<&str>) -> bool {
    matches!(
        name,
        Some("id" | "identifier" | "value" | "expiresAt" | "createdAt" | "updatedAt")
    )
}

/// The adapter owns this phase between its real write and after-create hooks.
/// It is also used inside transactions, before commit/deferred after hooks.
#[derive(Clone)]
pub struct VerificationPublication {
    pub store_in_database: bool,
    pub secondary_storage: Option<Arc<dyn CacheAdapter>>,
    pub cache_key: String,
}
impl VerificationPublication {
    pub async fn publish(&self, snapshot: &VerificationSnapshot) -> AuthResult<()> {
        if let Some(cache) = &self.secondary_storage
            && let Some(expiry) = snapshot
                .expiry
                .or_else(|| date_value(snapshot.data.get("expiresAt")))
        {
            let ttl = (expiry - Utc::now().timestamp_millis()).div_euclid(1000);
            if ttl > 0 {
                cache
                    .set(
                        &self.cache_key,
                        &json::to_string(snapshot.data())?,
                        Duration::seconds(ttl),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn update_cached(
        &self,
        data: &UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let Some(mut snapshot) = self.cached().await? else {
            return Ok(None);
        };
        let mut fields = spread(&snapshot.data);
        patch(&mut fields, data);
        snapshot.data = JsValue::Object(fields);
        snapshot.expiry = date_value(snapshot.data.get("expiresAt"));
        self.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    pub async fn refresh_cached(&self, updated: &VerificationSnapshot) -> AuthResult<()> {
        if let Some(mut cached) = self.cached().await? {
            let mut fields = spread(&cached.data);
            fields.extend(spread(&updated.data));
            cached.data = JsValue::Object(fields);
            cached.expiry = updated.expiry;
            self.publish(&cached).await?;
        }
        Ok(())
    }

    async fn cached(&self) -> AuthResult<Option<VerificationSnapshot>> {
        let Some(cache) = &self.secondary_storage else {
            return Ok(None);
        };
        Ok(cache
            .get(&self.cache_key)
            .await?
            .as_deref()
            .and_then(VerificationSnapshot::cached))
    }
}

/// Minimum time between two sweeps of every expired verification row.
const VERIFICATION_CLEANUP_INTERVAL_MS: i64 = 60_000;

/// Throttles the expired-row sweep of verification lookups to once a minute
/// per auth instance. Clones share one schedule.
#[derive(Debug, Clone, Default)]
pub(crate) struct VerificationCleanupSchedule(Arc<std::sync::atomic::AtomicI64>);

impl VerificationCleanupSchedule {
    /// Claim the sweep due at `now` (Unix milliseconds), deferring the next one
    /// by the cleanup interval. Concurrent callers cannot claim the same sweep.
    fn claim(&self, now: i64) -> bool {
        use std::sync::atomic::Ordering;
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                (now >= next).then_some(now + VERIFICATION_CLEANUP_INTERVAL_MS)
            })
            .is_ok()
    }
}

pub struct VerificationService<'a, S: AuthSchema> {
    config: &'a VerificationConfig,
    database_id: Option<&'a DatabaseIdStrategy>,
    serial_ids: bool,
    database: &'a dyn AuthStore<S>,
    cleanup_schedule: VerificationCleanupSchedule,
}
impl<S: AuthSchema> AuthContext<S> {
    #[must_use]
    pub fn verifications(&self) -> VerificationService<'_, S> {
        VerificationService {
            config: &self.config.verification,
            database_id: self.config.advanced.database.generate_id.as_ref(),
            serial_ids: self.config.advanced.database.serial_ids(),
            database: self.database.as_ref(),
            cleanup_schedule: self.extensions.cloned_or_default(),
        }
    }
}
/// A database consumption prepared outside the transaction that spends it.
pub struct VerificationConsumption {
    identifiers: Vec<String>,
    secondary_storage: Option<Arc<dyn CacheAdapter>>,
    config: VerificationConfig,
    field_storage: Option<AdapterFieldStorage>,
}

impl VerificationConsumption {
    /// Spend the verification on `tx`, as [`VerificationService::consume`]
    /// does. A rolled-back transaction leaves it usable.
    ///
    /// # Errors
    ///
    /// Propagates transaction storage errors.
    pub async fn consume_in<S: AuthSchema>(
        &self,
        tx: &dyn crate::store::AuthTransaction<S>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        for stored in &self.identifiers {
            if let Some(snapshot) = tx
                .consume_verification_record(stored, &self.config, self.field_storage)
                .await?
            {
                return Ok((!snapshot.is_expired()).then_some(snapshot));
            }
        }
        Ok(None)
    }
    /// Drop cached copies once the consuming transaction has committed.
    ///
    /// # Errors
    ///
    /// Propagates secondary-storage errors.
    pub async fn evict(&self) -> AuthResult<()> {
        match &self.secondary_storage {
            Some(cache) => evict_cached(cache.as_ref(), &self.identifiers).await,
            None => Ok(()),
        }
    }
}

async fn evict_cached(cache: &dyn CacheAdapter, identifiers: &[String]) -> AuthResult<()> {
    match identifiers {
        [stored, plain] => {
            let stored_key = key(stored);
            let plain_key = key(plain);
            // Both invalidations start even when one backend call
            // fails, matching the independent cache publication.
            let (stored_result, plain_result) =
                tokio::join!(cache.delete(&stored_key), cache.delete(&plain_key));
            stored_result?;
            plain_result
        }
        [stored] => cache.delete(&key(stored)).await,
        _ => Err(AuthError::internal(
            "Invalid verification identifier candidate count",
        )),
    }
}

impl<S: AuthSchema> VerificationService<'_, S> {
    fn physical(&self) -> bool {
        self.config.uses_database()
    }

    fn attach_adapter_policy(&self, fields: &mut FieldValues, create: bool) {
        if self.physical() {
            self.config.attach_adapter_policy(fields, create);
        }
    }

    fn check_field_storage(&self) -> AuthResult<()> {
        if self.physical()
            && !self.config.additional_fields.is_empty()
            && self.database.verification_field_storage().is_none()
        {
            return Err(AuthError::not_implemented(
                "Verification fields are unsupported by this store",
            ));
        }
        Ok(())
    }

    async fn stored_identifier(&self, identifier: &str) -> AuthResult<String> {
        self.config
            .store_identifier
            .strategy(identifier)
            .process(identifier)
            .await
    }
    async fn identifiers(&self, identifier: &str) -> AuthResult<Vec<String>> {
        let mut identifiers = vec![self.stored_identifier(identifier).await?];
        if !matches!(
            self.config.store_identifier.strategy(identifier),
            VerificationIdentifierStrategy::Plain
        ) {
            identifiers.push(identifier.to_owned());
        }
        Ok(identifiers)
    }
    async fn prepare(
        &self,
        mut data: VerificationCreation,
    ) -> AuthResult<(VerificationCreation, VerificationPublication)> {
        self.check_field_storage()?;
        data.identifier = self.stored_identifier(&data.identifier).await?;
        self.attach_adapter_policy(&mut data.additional_fields, true);
        let publication = self.publication(&data.identifier);
        Ok((data, publication))
    }
    fn publication(&self, stored_identifier: &str) -> VerificationPublication {
        VerificationPublication {
            store_in_database: self.physical(),
            secondary_storage: self.config.secondary_storage.clone(),
            cache_key: key(stored_identifier),
        }
    }
    pub async fn create(
        &self,
        data: impl Into<VerificationCreation>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let (data, publication) = self.prepare(data.into()).await?;
        self.database
            .create_verification_record(data, publication)
            .await
    }
    /// Store a verification before returning or delivering its credential.
    ///
    /// # Errors
    /// Returns an error if storage fails or a before hook vetoes creation.
    pub async fn create_required(&self, data: impl Into<VerificationCreation>) -> AuthResult<()> {
        self.create(data)
            .await?
            .map(|_| ())
            .ok_or_else(AuthError::verification_creation_failed)
    }
    /// Store the current OTP generation or read the concurrent insert that won.
    ///
    /// # Errors
    /// Propagates storage and hook errors other than a concurrent unique collision.
    pub async fn create_or_find(
        &self,
        data: impl Into<VerificationCreation>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.check_field_storage()?;
        let mut data = data.into();
        let identifier = data.identifier.clone();
        let stored = self.stored_identifier(&identifier).await?;
        if !self.serial_ids && !matches!(self.database_id, Some(DatabaseIdStrategy::Custom(_))) {
            let digest = Sha256::digest(format!("verification:{stored}").as_bytes());
            data.id = Some(
                if matches!(self.database_id, Some(DatabaseIdStrategy::Uuid)) {
                    let mut bytes = [0_u8; 16];
                    bytes.copy_from_slice(&digest[..16]);
                    bytes[6] = (bytes[6] & 0x0f) | 0x50;
                    bytes[8] = (bytes[8] & 0x3f) | 0x80;
                    uuid::Uuid::from_bytes(bytes).to_string()
                } else {
                    URL_SAFE_NO_PAD.encode(&digest[..24])
                },
            );
        }
        data.identifier.clone_from(&stored);
        self.attach_adapter_policy(&mut data.additional_fields, true);
        match self
            .database
            .create_verification_record(data, self.publication(&stored))
            .await
        {
            Err(error) if error.is_unique_violation() => {
                if let Some(winner) = self.find(&identifier).await?
                    && winner.identifier().is_ok_and(|value| value == stored)
                {
                    return Ok(Some(winner));
                }
                Err(error)
            }
            result => result,
        }
    }

    /// Restore an OTP after consumption if a later generation has not replaced it.
    ///
    /// # Errors
    /// Propagates storage and hook errors.
    pub async fn restore(
        &self,
        mut data: VerificationCreation,
        consumed: &VerificationSnapshot,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let stored = self.stored_identifier(&data.identifier).await?;
        if let Some(issued) = self.find(&data.identifier).await?
            && issued.identifier().is_ok_and(|value| value == stored)
            && !issued.is_expired()
        {
            return Ok(Some(issued));
        }
        if let Some(created) =
            date_value(consumed.data.get("createdAt")).and_then(DateTime::from_timestamp_millis)
        {
            data.created_at = created;
        }
        self.create_or_find(data).await
    }
    pub async fn create_in_transaction(
        &self,
        tx: &dyn AuthTransaction<S>,
        data: impl Into<VerificationCreation>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let (data, publication) = self.prepare(data.into()).await?;
        tx.create_verification_record(data, publication).await
    }
    pub async fn find(&self, identifier: &str) -> AuthResult<Option<VerificationSnapshot>> {
        self.check_field_storage()?;
        let identifiers = self.identifiers(identifier).await?;
        if let Some(cache) = &self.config.secondary_storage {
            for stored in &identifiers {
                if let Some(snapshot) = cache
                    .get(&key(stored))
                    .await?
                    .as_deref()
                    .and_then(VerificationSnapshot::cached)
                {
                    return Ok(Some(snapshot));
                }
            }
            if !self.physical() {
                return Ok(None);
            }
        }
        let mut found = None;
        for stored in &identifiers {
            found = self
                .database
                .get_latest_verification_record(stored, self.config)
                .await?;
            if found.is_some() {
                break;
            }
        }
        if self.config.disable_cleanup {
            return Ok(found);
        }
        let now = Utc::now().timestamp_millis();
        if self.cleanup_schedule.claim(now) {
            _ = self.database.delete_expired_verifications().await?;
        } else if let Some(found) = &found
            && found
                .expires_at()
                .is_ok_and(|expiry| expiry.timestamp_millis() < now)
        {
            // Not every reader checks the expiry, so a lookup that finds an
            // expired row deletes every expired row of that identifier and no
            // later lookup returns one. The throttled sweep above only bounds
            // table growth.
            _ = self
                .database
                .delete_expired_verifications_by_identifier(found.identifier()?)
                .await?;
        }
        Ok(found)
    }
    pub async fn delete(&self, identifier: &str) -> AuthResult<()> {
        let stored = self.stored_identifier(identifier).await?;
        if let Some(cache) = &self.config.secondary_storage {
            cache.delete(&key(&stored)).await?;
        }
        if self.physical() {
            self.database
                .delete_verifications_by_identifier(&stored)
                .await?;
        }
        Ok(())
    }
    pub async fn consume(&self, identifier: &str) -> AuthResult<Option<VerificationSnapshot>> {
        self.check_field_storage()?;
        let identifiers = self.identifiers(identifier).await?;
        let mut consumed = None;
        if let Some(cache) = self
            .config
            .secondary_storage
            .as_ref()
            .filter(|_| !self.physical())
        {
            for stored in &identifiers {
                consumed = cache
                    .get_and_delete(&key(stored))
                    .await?
                    .as_deref()
                    .and_then(VerificationSnapshot::cached)
                    .and_then(VerificationSnapshot::hydrate);
                if consumed.is_some() {
                    for other in &identifiers {
                        if other != stored {
                            cache.delete(&key(other)).await?;
                        }
                    }
                    break;
                }
            }
        } else {
            for stored in &identifiers {
                consumed = self
                    .database
                    .consume_verification_record(stored, self.config)
                    .await?;
                if consumed.is_some() {
                    break;
                }
            }
            if consumed.is_some()
                && let Some(cache) = &self.config.secondary_storage
            {
                evict_cached(cache.as_ref(), &identifiers).await?;
            }
        }
        Ok(consumed.filter(|value| !value.is_expired()))
    }
    /// Prepare a consumption that joins an adapter transaction, or `None` when
    /// values live only in secondary storage and cannot roll back.
    ///
    /// # Errors
    ///
    /// Propagates identifier hashing errors.
    pub async fn transactional_consumption(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationConsumption>> {
        if !self.physical() {
            return Ok(None);
        }
        self.check_field_storage()?;
        Ok(Some(VerificationConsumption {
            identifiers: self.identifiers(identifier).await?,
            secondary_storage: self.config.secondary_storage.clone(),
            config: self.config.clone(),
            field_storage: self.database.verification_field_storage(),
        }))
    }
    pub async fn update(
        &self,
        identifier: &str,
        mut data: UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.check_field_storage()?;
        let stored = self.stored_identifier(identifier).await?;
        self.attach_adapter_policy(&mut data.additional_fields, false);
        self.database
            .update_verification_record(&stored, data, Some(&self.publication(&stored)))
            .await
    }
    pub async fn reserve(&self, mut data: CreateVerification) -> AuthResult<bool> {
        self.check_field_storage()?;
        let logical = data.identifier.clone();
        data.identifier = self.stored_identifier(&logical).await?;
        if !self.physical() {
            return Err(AuthError::internal(
                "reserveVerificationValue requires database-backed verification storage. Set verification.storeInDatabase to true for flows that reserve verification values.",
            ));
        }
        let mut fields = FieldValues::new();
        self.config.attach_adapter_policy(&mut fields, true);
        let Some(model) = self
            .database
            .reserve_verification_with_fields(&logical, data, fields)
            .await?
        else {
            return Ok(false);
        };
        let mut snapshot = VerificationSnapshot::from_model(&model);
        if let JsValue::Object(fields) = &mut snapshot.data {
            _ = fields.shift_remove("createdAt");
            _ = fields.shift_remove("updatedAt");
        }
        VerificationPublication {
            store_in_database: true,
            secondary_storage: self.config.secondary_storage.clone(),
            cache_key: key(model.identifier()),
        }
        .publish(&snapshot)
        .await?;
        Ok(true)
    }
}

fn date_json(date: DateTime<Utc>) -> String {
    crate::utils::datetime::json_date_millis(date.timestamp_millis())
}
fn key(identifier: &str) -> String {
    format!("verification:{identifier}")
}
fn number(value: Option<&JsValue>) -> f64 {
    match value {
        Some(JsValue::Null) => 0.0,
        Some(JsValue::Bool(value)) => f64::from(u8::from(*value)),
        Some(JsValue::Number(value)) => *value,
        Some(JsValue::String(value)) => value
            .as_str()
            .and_then(string_to_number)
            .unwrap_or(f64::NAN),
        Some(JsValue::Array(values)) => array_string(values)
            .as_deref()
            .and_then(string_to_number)
            .unwrap_or(f64::NAN),
        _ => f64::NAN,
    }
}
fn date_value(value: Option<&JsValue>) -> Option<i64> {
    match value {
        Some(JsValue::String(value)) => value
            .as_str()
            .and_then(crate::utils::datetime::parse_date_millis),
        Some(JsValue::Array(values)) => array_string(values)
            .as_deref()
            .and_then(crate::utils::datetime::parse_date_millis),
        Some(JsValue::Object(_)) | None => None,
        _ => {
            let millis = number(value);
            if millis.is_finite() && millis.abs() <= 8_640_000_000_000_000.0 {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "JavaScript Date TimeClip truncates finite milliseconds within its exact range"
                )]
                Some(millis.trunc() as i64)
            } else {
                None
            }
        }
    }
}
fn array_string(values: &[JsValue]) -> Option<String> {
    JsValue::Array(values.to_vec()).coerce_string().ok()
}

fn spread(value: &JsValue) -> crate::utils::json::JsObject {
    match value {
        JsValue::Object(fields) => fields.clone(),
        JsValue::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| (index.to_string().into(), value.clone()))
            .collect(),
        JsValue::String(value) => value
            .code_units()
            .iter()
            .copied()
            .enumerate()
            .map(|(index, value)| {
                (
                    index.to_string().into(),
                    JsValue::String(crate::utils::json::JsString::from_code_units(vec![value])),
                )
            })
            .collect(),
        _ => IndexMap::new(),
    }
}
fn patch(fields: &mut crate::utils::json::JsObject, data: &UpdateVerification) {
    fields.extend(
        data.additional_fields
            .update_own_properties()
            .into_iter()
            .filter(|(name, _)| !verification_core_field(name.as_str())),
    );
    if let Some(value) = &data.value {
        _ = fields.insert("value".into(), JsValue::String(value.clone().into()));
    }
    if let Some(expires) = data.expires_at {
        _ = fields.insert(
            "expiresAt".into(),
            JsValue::String(date_json(expires).into()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[tokio::test]
    async fn verification_restore_keeps_an_otp_issued_during_the_check() {
        let store = Arc::new(crate::test_store::MemoryStore::default());
        let mut config = crate::AuthConfig::new("verification-resend-test-secret");
        config.verification.secondary_storage =
            Some(Arc::new(crate::store::MemoryCacheAdapter::new()));
        let context = AuthContext::<crate::test_store::BundledSchema>::new(Arc::new(config), store);
        let service = context.verifications();
        let proof = |value: &str| CreateVerification {
            identifier: "email-otp".into(),
            value: value.into(),
            expires_at: Utc::now() + Duration::minutes(10),
        };

        service.create_required(proof("first:0")).await.unwrap();
        let consumed = service.consume("email-otp").await.unwrap().unwrap();
        assert!(
            service
                .update("email-otp", UpdateVerification::default())
                .await
                .unwrap()
                .is_none()
        );
        service.create_required(proof("resend:0")).await.unwrap();
        let actual = service
            .restore(proof("first:1").into(), &consumed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual.value().unwrap(), "resend:0");
        let still_valid = service.consume("email-otp").await.unwrap().unwrap();
        assert_eq!(still_valid.value().unwrap(), "resend:0");
    }

    #[test]
    fn expanded_verification_dates_survive_cache_hydration() {
        for (year, expected) in [
            (10000, "+010000-01-01T00:00:00.000Z"),
            (-1, "-000001-01-01T00:00:00.000Z"),
        ] {
            let date = Utc.with_ymd_and_hms(year, 1, 1, 0, 0, 0).unwrap();
            let snapshot = VerificationCreation {
                additional_fields: Default::default(),
                id: None,
                identifier: "test".into(),
                value: "value".into(),
                expires_at: date,
                created_at: date,
                updated_at: date,
            }
            .snapshot();
            for field in ["expiresAt", "createdAt", "updatedAt"] {
                assert_eq!(
                    snapshot.data().get(field).and_then(JsValue::as_str),
                    Some(expected)
                );
            }
            let raw = json::to_string(snapshot.data()).unwrap();
            let cached = VerificationSnapshot::cached(&raw)
                .unwrap()
                .hydrate()
                .unwrap();
            assert_eq!(cached.expires_at().unwrap(), date);
        }
    }

    /// Upstream #12593 and #12626: lookups sweep every expired row at most once
    /// a minute, and a lookup that finds an expired row deletes that
    /// identifier's expired rows so no later lookup returns one.
    #[tokio::test]
    async fn lookups_throttle_the_sweep_and_drop_an_expired_match() {
        use crate::store::VerificationStore;
        let store = Arc::new(crate::test_store::MemoryStore::default());
        let config = Arc::new(crate::AuthConfig::new("verification-cleanup-test-secret"));
        let context =
            AuthContext::<crate::test_store::BundledSchema>::new(config.clone(), store.clone());
        let service = context.verifications();
        let create = |identifier: &str, minutes: i64| CreateVerification {
            identifier: identifier.into(),
            value: "value".into(),
            expires_at: Utc::now() + Duration::minutes(minutes),
        };
        let remaining = |identifier: &'static str| {
            let store = Arc::clone(&store);
            async move {
                store
                    .get_latest_verification_by_identifier(identifier)
                    .await
                    .unwrap()
                    .is_some()
            }
        };

        // The first lookup sweeps.
        _ = store
            .create_verification(create("first", -1))
            .await
            .unwrap();
        assert!(service.find("missing").await.unwrap().is_none());
        assert!(!remaining("first").await);

        // Within the interval, an unrelated lookup leaves expired rows alone.
        _ = store
            .create_verification(create("other", -1))
            .await
            .unwrap();
        _ = store
            .create_verification(create("found", -1))
            .await
            .unwrap();
        assert!(service.find("missing").await.unwrap().is_none());
        assert!(remaining("other").await);

        // A lookup that finds an expired row still returns it once, then
        // removes that identifier's expired rows only.
        let found = service.find("found").await.unwrap().unwrap();
        assert!(found.is_expired());
        assert!(!remaining("found").await);
        assert!(remaining("other").await);
        assert!(service.find("found").await.unwrap().is_none());

        // Clones of one auth context share the schedule.
        let cloned = context.clone();
        let service = cloned.verifications();
        assert!(service.find("missing").await.unwrap().is_none());
        assert!(remaining("other").await);

        // A fresh instance sweeps again even when it uses the same config and store.
        let fresh = AuthContext::<crate::test_store::BundledSchema>::new(config, store.clone());
        let service = fresh.verifications();
        assert!(service.find("missing").await.unwrap().is_none());
        assert!(!remaining("other").await);
    }
}
