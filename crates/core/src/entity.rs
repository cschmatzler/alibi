//! Entity traits for the Alibi framework.
//!
//! These traits define the interface that entity types must implement.
//! The framework accesses entity fields through these trait methods,
//! allowing users to define their own entity structs with custom field names
//! and extra fields.
//!
//! Implement these traits manually for any custom types used inside the auth
//! runtime.

use crate::AuthError;
use crate::types::InvitationStatus;
use crate::{AdapterOutput, AuthResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Conversion between an application timestamp field and the auth UTC clock.
///
/// `NaiveDateTime` fields represent UTC wall-clock values, never local time.
/// `i64` fields store Unix epoch milliseconds, as in generated Drizzle SQLite schemas.
/// The optional implementation preserves typed absence in model mutations.
pub trait AuthTimestamp: Sized {
    /// Whether the database representation is a signed integer in milliseconds.
    const STORES_MILLIS: bool = false;
    /// The core timestamp shape (`DateTime<Utc>` or its optional form).
    type UtcValue;
    /// Convert a core UTC timestamp into the model representation.
    fn from_utc(value: Self::UtcValue) -> Self;
    /// Interpret the model timestamp on the core UTC clock.
    fn into_utc(self) -> Self::UtcValue;
}

impl AuthTimestamp for chrono::NaiveDateTime {
    type UtcValue = DateTime<Utc>;
    fn from_utc(value: Self::UtcValue) -> Self {
        value.naive_utc()
    }
    fn into_utc(self) -> Self::UtcValue {
        self.and_utc()
    }
}

impl AuthTimestamp for i64 {
    const STORES_MILLIS: bool = true;
    type UtcValue = DateTime<Utc>;
    fn from_utc(value: Self::UtcValue) -> Self {
        value.timestamp_millis()
    }
    fn into_utc(self) -> Self::UtcValue {
        DateTime::from_timestamp_millis(self).unwrap_or(DateTime::UNIX_EPOCH)
    }
}

impl<Tz: chrono::TimeZone> AuthTimestamp for DateTime<Tz>
where
    Self: From<DateTime<Utc>>,
{
    type UtcValue = DateTime<Utc>;
    fn from_utc(value: Self::UtcValue) -> Self {
        value.into()
    }
    fn into_utc(self) -> Self::UtcValue {
        self.with_timezone(&Utc)
    }
}

impl<T: AuthTimestamp> AuthTimestamp for Option<T> {
    const STORES_MILLIS: bool = T::STORES_MILLIS;
    type UtcValue = Option<T::UtcValue>;
    fn from_utc(value: Self::UtcValue) -> Self {
        value.map(T::from_utc)
    }
    fn into_utc(self) -> Self::UtcValue {
        self.map(T::into_utc)
    }
}

/// Trait representing a user entity.
///
/// The framework reads user fields through these getters. Custom types
/// must provide all framework fields and may have additional fields.
pub trait AuthUser: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    /// Physical user table used by adapter-owned migrations.
    fn storage_table_name() -> &'static str {
        "user"
    }

    /// Encode the complete typed model for a trusted secondary backend.
    /// Custom entities can opt in without adding a Deserialize bound to all schemas.
    fn secondary_snapshot(&self) -> AuthResult<crate::utils::json::JsValue> {
        Err(AuthError::NotImplemented(
            "Secondary model encoding is unsupported".into(),
        ))
    }
    /// Restore a model from a trusted secondary backend, before public projection.
    /// Generated user codecs normalize native booleans/dates for typed accessors.
    /// Unrepresentable dates and null nonoptional names use typed surrogates;
    /// use `from_secondary_snapshot_record` to retain the observable value.
    /// A surrogate name is not an authoritative adapter value.
    fn from_secondary_snapshot(_snapshot: crate::utils::json::JsValue) -> AuthResult<Self> {
        Err(AuthError::NotImplemented(
            "Secondary model decoding is unsupported".into(),
        ))
    }

    /// Overlay declared native values before secondary serialization.
    /// Custom codecs must override this when native corrections are nonempty;
    /// silently encoding only the typed model would change the stored values.
    fn secondary_snapshot_with_native_output(
        &self,
        native: &AdapterOutput,
    ) -> AuthResult<crate::utils::json::JsValue> {
        if !native.is_empty() {
            return Err(AuthError::NotImplemented(
                "Native user secondary encoding is unsupported".into(),
            ));
        }
        self.secondary_snapshot()
    }

    /// Decode a secondary user while retaining declared native scalar output.
    /// The default supports typed-only codecs; native-aware codecs must override
    /// both this method and `secondary_snapshot_with_native_output`.
    fn from_secondary_snapshot_record(
        snapshot: crate::utils::json::JsValue,
    ) -> AuthResult<crate::AdapterRecord<Self>> {
        crate::AdapterRecord::physical(Self::from_secondary_snapshot(snapshot)?)
    }

    /// Decode configured additional user fields without trusting arbitrary cache keys.
    /// Declared entity codecs already know their fields; dynamic wire views use
    /// the effective registered field set supplied by the initialized store.
    fn from_secondary_snapshot_record_with_fields(
        snapshot: crate::utils::json::JsValue,
        _allowed: &crate::field_policy::FieldConfigs,
    ) -> AuthResult<crate::AdapterRecord<Self>> {
        Self::from_secondary_snapshot_record(snapshot)
    }

    /// A genuine retained adapter result, including declared undefined values.
    fn adapter_snapshot(&self) -> Option<&AdapterOutput> {
        None
    }
    /// A chosen authenticated view is already projected and must remain exact.
    fn retained_user_view(&self) -> Option<&crate::UserView> {
        None
    }
    /// Physical application/plugin values; public policy is applied separately.
    fn additional_js_fields(&self) -> AuthResult<crate::utils::json::JsObject> {
        Ok(Default::default())
    }
    /// Physical JSON cells for the unsupported-JSON adapter output stage.
    fn adapter_js_fields(
        &self,
        exact: &std::collections::BTreeSet<String>,
    ) -> AuthResult<crate::utils::json::JsObject> {
        if exact.is_empty() {
            return self.additional_js_fields();
        }
        Err(crate::AuthError::not_implemented(
            "The model does not expose physical JSON fields",
        ))
    }
    /// Explicit fallible UTF-8/ordinary JSON projection.
    fn additional_fields(&self) -> AuthResult<crate::field_policy::FieldOutput> {
        AdapterOutput::from_js_values(self.additional_js_fields()?).to_field_output()
    }
    fn id(&self) -> Cow<'_, str>;
    fn email(&self) -> Option<&str>;
    fn name(&self) -> Option<&str>;
    fn email_verified(&self) -> bool;
    fn image(&self) -> Option<&str>;
    fn created_at(&self) -> DateTime<Utc>;
    fn updated_at(&self) -> DateTime<Utc>;
    fn username(&self) -> Option<&str>;
    fn display_username(&self) -> Option<&str>;
    fn two_factor_enabled(&self) -> bool;
    /// Persisted plugin state. `None` preserves an absent or unset field.
    fn two_factor_enabled_value(&self) -> Option<bool> {
        Some(self.two_factor_enabled())
    }
    fn role(&self) -> Option<&str>;
    fn banned(&self) -> bool;
    /// Persisted plugin state. `None` preserves an absent or unset field.
    fn banned_value(&self) -> Option<bool> {
        Some(self.banned())
    }
    fn ban_reason(&self) -> Option<&str>;
    fn ban_expires(&self) -> Option<DateTime<Utc>>;
    fn metadata(&self) -> crate::utils::json::JsValue;
    /// Anonymous-plugin state; `None` means the field is absent or unset.
    fn is_anonymous(&self) -> Option<bool> {
        None
    }
    fn phone_number(&self) -> Option<&str> {
        None
    }
    fn phone_number_verified(&self) -> Option<bool> {
        None
    }
    fn last_login_method(&self) -> Option<&str> {
        None
    }
}

/// Trait representing a session entity.
pub trait AuthSession: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    /// Restore logical cache fields using the initialized adapter bindings.
    fn from_secondary_snapshot_with_fields(
        snapshot: crate::utils::json::JsValue,
        _fields: &crate::field_policy::FieldConfigs,
    ) -> AuthResult<Self> {
        Self::from_secondary_snapshot(snapshot)
    }
    /// Encode a new session using its original creation clock, before database rounding.
    ///
    /// Manual codecs must override this when their model needs a timestamp correction.
    fn secondary_snapshot_for_creation(
        &self,
        created_at: DateTime<Utc>,
    ) -> AuthResult<crate::utils::json::JsValue> {
        if self.created_at() == created_at {
            self.secondary_snapshot()
        } else {
            Err(AuthError::not_implemented(
                "Secondary session creation timestamp correction is unsupported",
            ))
        }
    }

    /// Encode trusted adapter output without changing the typed storage authority.
    fn secondary_snapshot_with_native_output(
        &self,
        native: &AdapterOutput,
    ) -> AuthResult<crate::utils::json::JsValue> {
        if native.is_empty() {
            self.secondary_snapshot()
        } else {
            Err(AuthError::not_implemented(
                "Secondary session output correction is unsupported",
            ))
        }
    }

    /// The original prehook clock takes precedence over projected creation output.
    fn secondary_snapshot_for_creation_with_native_output(
        &self,
        created_at: DateTime<Utc>,
        native: &AdapterOutput,
    ) -> AuthResult<crate::utils::json::JsValue> {
        if native.is_empty() {
            self.secondary_snapshot_for_creation(created_at)
        } else {
            Err(AuthError::not_implemented(
                "Secondary session creation output correction is unsupported",
            ))
        }
    }

    /// Encode the complete typed model for a trusted secondary backend.
    /// Custom entities can opt in without adding a Deserialize bound to all schemas.
    fn secondary_snapshot(&self) -> AuthResult<crate::utils::json::JsValue> {
        Err(AuthError::NotImplemented(
            "Secondary model encoding is unsupported".into(),
        ))
    }
    /// Restore a model from a trusted secondary backend, before public projection.
    fn from_secondary_snapshot(_snapshot: crate::utils::json::JsValue) -> AuthResult<Self> {
        Err(AuthError::NotImplemented(
            "Secondary model decoding is unsupported".into(),
        ))
    }

    /// Recover logical adapter properties from a trusted physical cache snapshot.
    fn output_from_secondary_snapshot(
        _snapshot: crate::utils::json::JsValue,
    ) -> AuthResult<AdapterOutput> {
        Err(AuthError::not_implemented(
            "Secondary session output decoding is unsupported",
        ))
    }

    fn adapter_snapshot(&self) -> Option<&AdapterOutput> {
        None
    }
    fn retained_session_view(&self) -> Option<&crate::SessionView> {
        None
    }
    fn additional_js_fields(&self) -> AuthResult<crate::utils::json::JsObject> {
        Ok(Default::default())
    }
    /// Physical JSON cells for the unsupported-JSON adapter output stage.
    fn adapter_js_fields(
        &self,
        _exact: &std::collections::BTreeSet<String>,
    ) -> AuthResult<crate::utils::json::JsObject> {
        Err(crate::AuthError::not_implemented(
            "The model does not expose physical JSON fields",
        ))
    }
    /// Explicit fallible UTF-8/ordinary JSON projection.
    fn additional_fields(&self) -> AuthResult<crate::field_policy::FieldOutput> {
        AdapterOutput::from_js_values(self.additional_js_fields()?).to_field_output()
    }
    fn id(&self) -> Cow<'_, str>;
    fn expires_at(&self) -> DateTime<Utc>;
    fn token(&self) -> &str;
    fn created_at(&self) -> DateTime<Utc>;
    fn updated_at(&self) -> DateTime<Utc>;
    fn ip_address(&self) -> Option<&str>;
    fn user_agent(&self) -> Option<&str>;
    fn user_id(&self) -> Cow<'_, str>;
    fn impersonated_by(&self) -> Option<&str>;
    fn active_organization_id(&self) -> Option<&str>;
    fn active_team_id(&self) -> Option<&str> {
        None
    }
}

/// Trait representing an account entity (OAuth provider linking).
pub trait AuthAccount: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn adapter_snapshot(&self) -> Option<&AdapterOutput> {
        None
    }
    fn additional_js_fields(&self) -> AuthResult<crate::utils::json::JsObject> {
        Ok(Default::default())
    }
    /// Physical JSON cells for the unsupported-JSON adapter output stage.
    fn adapter_js_fields(
        &self,
        _exact: &std::collections::BTreeSet<String>,
    ) -> AuthResult<crate::utils::json::JsObject> {
        Err(crate::AuthError::not_implemented(
            "The model does not expose physical JSON fields",
        ))
    }
    /// Explicit fallible UTF-8/ordinary JSON projection.
    fn additional_fields(&self) -> AuthResult<crate::field_policy::FieldOutput> {
        AdapterOutput::from_js_values(self.additional_js_fields()?).to_field_output()
    }
    fn id(&self) -> Cow<'_, str>;
    fn account_id(&self) -> crate::utils::json::JsString;
    fn provider_id(&self) -> &str;
    fn user_id(&self) -> Cow<'_, str>;
    fn access_token(&self) -> Option<&str>;
    fn refresh_token(&self) -> Option<&str>;
    fn id_token(&self) -> Option<&str>;
    fn access_token_expires_at(&self) -> Option<DateTime<Utc>>;
    fn refresh_token_expires_at(&self) -> Option<DateTime<Utc>>;
    fn scope(&self) -> Option<&str>;
    fn password(&self) -> Option<&str>;
    fn created_at(&self) -> DateTime<Utc>;
    fn updated_at(&self) -> DateTime<Utc>;
}

/// Trait representing an organization entity.
pub trait AuthOrganization: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn additional_fields(&self) -> std::collections::BTreeMap<String, serde_json::Value> {
        std::collections::BTreeMap::default()
    }
    fn id(&self) -> Cow<'_, str>;
    fn name(&self) -> &str;
    fn slug(&self) -> &str;
    fn logo(&self) -> Option<&str>;
    /// Decoded logical metadata, not the adapter's encoded JSON storage cell.
    fn metadata(&self) -> Option<crate::utils::json::JsValue>;
    fn created_at(&self) -> DateTime<Utc>;
}

/// Trait representing an organization member entity.
pub trait AuthMember: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn id(&self) -> Cow<'_, str>;
    fn organization_id(&self) -> Cow<'_, str>;
    fn user_id(&self) -> Cow<'_, str>;
    fn role(&self) -> &str;
    fn created_at(&self) -> DateTime<Utc>;
}

/// Trait representing an invitation entity.
pub trait AuthInvitation: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn id(&self) -> Cow<'_, str>;
    fn organization_id(&self) -> Cow<'_, str>;
    fn email(&self) -> &str;
    fn role(&self) -> &str;
    fn optional_role(&self) -> Option<&str> {
        Some(self.role())
    }
    fn team_id(&self) -> Option<&str> {
        None
    }
    fn status(&self) -> &InvitationStatus;
    fn inviter_id(&self) -> Cow<'_, str>;
    fn expires_at(&self) -> DateTime<Utc>;
    fn created_at(&self) -> DateTime<Utc>;

    /// Check if the invitation is still pending.
    fn is_pending(&self) -> bool {
        *self.status() == InvitationStatus::Pending
    }

    /// Check if the invitation has expired.
    fn is_expired(&self) -> bool {
        self.expires_at() < Utc::now()
    }
}

/// Trait representing a verification token entity.
pub trait AuthVerification: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn additional_js_fields(&self) -> AuthResult<crate::utils::json::JsObject> {
        Ok(Default::default())
    }
    /// Physical application fields, with exact encoded JSON available to adapter callbacks.
    fn adapter_js_fields(
        &self,
        _exact: &std::collections::BTreeSet<String>,
    ) -> AuthResult<crate::utils::json::JsObject> {
        self.additional_js_fields()
    }
    fn id(&self) -> Cow<'_, str>;
    fn identifier(&self) -> &str;
    fn value(&self) -> &str;
    fn expires_at(&self) -> DateTime<Utc>;
    fn created_at(&self) -> DateTime<Utc>;
    fn updated_at(&self) -> DateTime<Utc>;
}

/// Trait representing a two-factor authentication entity.
pub trait AuthTwoFactor: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn id(&self) -> Cow<'_, str>;
    fn secret(&self) -> &str;
    fn backup_codes(&self) -> &str;
    fn user_id(&self) -> Cow<'_, str>;
    /// A nullable verification value is not explicitly false.
    fn verified(&self) -> Option<bool> {
        None
    }
    fn failed_verification_count(&self) -> Option<f64> {
        None
    }
    fn locked_until(&self) -> Option<DateTime<Utc>> {
        None
    }
}

/// Trait representing an API key entity.
pub trait AuthApiKey: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn id(&self) -> Cow<'_, str>;
    fn name(&self) -> Option<&str>;
    fn start(&self) -> Option<&str>;
    /// Full starting characters, including isolated UTF-16 units when the store supports them.
    fn start_js(&self) -> Option<Cow<'_, crate::utils::json::JsString>> {
        self.start().map(|value| Cow::Owned(value.into()))
    }
    fn prefix(&self) -> Option<&str>;
    fn key_hash(&self) -> &str;
    /// Owner of the key — a user id, or an organization id when the key's
    /// configuration references organizations.
    fn reference_id(&self) -> Cow<'_, str>;
    /// Name of the API-key configuration this key belongs to (`"default"`
    /// unless the application registers named configurations).
    fn config_id(&self) -> Cow<'_, str>;
    fn refill_interval(&self) -> Option<f64>;
    fn refill_amount(&self) -> Option<f64>;
    fn last_refill_at(&self) -> Option<&str>;
    fn enabled(&self) -> bool;
    fn rate_limit_enabled(&self) -> bool;
    fn rate_limit_time_window(&self) -> Option<f64>;
    fn rate_limit_max(&self) -> Option<f64>;
    fn request_count(&self) -> Option<f64>;
    fn remaining(&self) -> Option<f64>;
    fn last_request(&self) -> Option<&str>;
    fn expires_at(&self) -> Option<&str>;
    fn created_at(&self) -> &str;
    fn updated_at(&self) -> &str;
    fn permissions(&self) -> Option<&str>;
    fn metadata(&self) -> Option<&str>;
}

/// Trait representing a passkey entity.
pub trait AuthPasskey: Clone + Send + Sync + Serialize + std::fmt::Debug + 'static {
    fn id(&self) -> Cow<'_, str>;
    fn name(&self) -> &crate::utils::json::JsValue;
    fn public_key(&self) -> &str;
    fn user_id(&self) -> Cow<'_, str>;
    fn credential_id(&self) -> &str;
    fn counter(&self) -> u64;
    fn device_type(&self) -> &str;
    fn backed_up(&self) -> bool;
    fn transports(&self) -> &crate::utils::json::JsValue;
    fn created_at(&self) -> &crate::utils::json::JsValue;
    fn aaguid(&self) -> &crate::utils::json::JsValue;
}

/// Minimal user info for member-related API responses.
///
/// This is a concrete framework type (not generic) used to project
/// user fields into member responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberUserView {
    pub id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub image: Option<String>,
}

impl MemberUserView {
    /// Construct from any type implementing [`AuthUser`].
    #[must_use]
    pub fn from_user(user: &impl AuthUser) -> Self {
        Self {
            id: user.id().to_string(),
            email: user.email().map(ToOwned::to_owned),
            name: user.name().map(ToOwned::to_owned),
            image: user.image().map(ToOwned::to_owned),
        }
    }
}
