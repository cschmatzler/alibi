//! Ephemeral no-database identity provisioning and cookie-only sessions.
//!
//! This store has no database connection. The initialized store wrapper keeps
//! ephemeral session records for cookie bypass and instance-local logout.
//! User/account/verification provisioning is instance-local, as in the pinned
//! no-database memory adapter. Two-factor, passkey, API-key, device-code, JWK,
//! wallet, SSO, OAuth provider, and organization records share that instance-local lifetime.
//! Applications can also use cookie-only sessions with durable SQL user storage.
use crate::types::OrganizationRole;
use crate::{
    ApiKey, AuthError, AuthResult, AuthSchema, DeviceCode, Invitation, Jwk, Member, Organization,
    Passkey, Team, TeamMember, TwoFactor, WalletAddress,
};
use indexmap::IndexMap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
mod accounts;
mod sessions;
mod users;
mod verifications;

mod api_keys;
mod device_codes;
mod invitations;
mod jwks;
mod members;
mod oauth;
mod optional_records;
mod organizations;
mod roles;
mod scim;
mod sso;
mod stripe;
mod teams;
mod transaction;
mod wallets;

use crate::{AccountView, SessionView, UserView, VerificationView};

/// Wire schema for deployments that do not configure a database.
pub struct StatelessSchema;
impl AuthSchema for StatelessSchema {
    fn user_from_cookie_cache(user: UserView) -> Option<UserView> {
        Some(user)
    }
    type User = UserView;
    type Session = SessionView;
    type Account = AccountView;
    type Verification = VerificationView;
}

/// Instance-local provisioning without durable persistence. Session ownership
/// comes from trusted issuance; the initialized wrapper retains ephemeral sessions.
pub struct StatelessStore {
    state: Mutex<IdentityState>,
    organizations: Mutex<OrganizationState>,
    find_many_limit: crate::config::FindManyLimit,
    retain_sessions: bool,
    preserve_undefined_user_fields: bool,
    instrument_database: bool,
    database_ids: Option<crate::config::AdvancedDatabaseConfig>,
    sso_fields: Arc<crate::field_policy::SessionFields>,
    verification: Arc<crate::config::VerificationConfig>,
    serial_ids: Arc<Mutex<HashMap<&'static str, u64>>>,
    scim_managed: Arc<Mutex<scim::ManagedRecords>>,
}

#[derive(Default, Clone)]
struct IdentityState {
    users: Vec<(crate::store::memory_user_id::MemoryUserId, UserView)>,
    accounts: IndexMap<String, AccountView>,
    sessions: IndexMap<String, SessionView>,
    verifications: IndexMap<String, verifications::MemoryVerification>,
    two_factors: IndexMap<String, TwoFactor>,
    passkeys: IndexMap<String, Passkey>,
    api_keys: IndexMap<String, ApiKey>,
    device_codes: IndexMap<String, DeviceCode>,
    device_code_fields: IndexMap<String, serde_json::Map<String, serde_json::Value>>,
    jwks: IndexMap<String, Jwk>,
    wallets: IndexMap<String, WalletAddress>,
    sso_providers: IndexMap<String, crate::store::SsoProvider>,
    oauth: oauth::OAuthState,
    subscriptions: IndexMap<String, crate::store::StripeSubscription>,
    scim: scim::ScimData,
}

#[derive(Default, Clone)]
struct OrganizationState {
    organizations: IndexMap<String, Organization>,
    members: IndexMap<String, Member>,
    invitations: IndexMap<String, Invitation>,
    teams: IndexMap<String, Team>,
    team_members: IndexMap<String, TeamMember>,
    roles: IndexMap<String, OrganizationRole>,
}

impl Default for StatelessStore {
    fn default() -> Self {
        Self::with_find_many_limit(100)
    }
}

impl StatelessStore {
    /// Use the configured adapter page bound for native organization rows.
    #[must_use]
    pub fn with_find_many_limit(find_many_limit: usize) -> Self {
        Self {
            state: Mutex::default(),
            organizations: Mutex::default(),
            find_many_limit: crate::config::FindManyLimit::Integer(find_many_limit),
            retain_sessions: false,
            preserve_undefined_user_fields: false,
            instrument_database: false,
            database_ids: None,
            sso_fields: Arc::default(),
            verification: Arc::default(),
            serial_ids: Arc::default(),
            scim_managed: Arc::default(),
        }
    }

    /// Use the configured OpenTelemetry provider for in-memory database operations.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_database_instrumentation(mut self, enabled: bool) -> Self {
        self.instrument_database = enabled;
        self
    }

    /// Apply the configured page limit to in-memory records.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_find_many_page_limit(mut self, limit: crate::config::FindManyLimit) -> Self {
        self.find_many_limit = limit;
        self
    }

    /// Create an in-memory adapter with session rows that live with this store.
    #[must_use]
    pub fn with_in_memory_sessions(find_many_limit: usize) -> Self {
        Self {
            retain_sessions: true,
            preserve_undefined_user_fields: true,
            database_ids: Some(crate::config::AdvancedDatabaseConfig::default()),
            ..Self::with_find_many_limit(find_many_limit)
        }
    }

    /// Keep missing user properties omitted in the adapter's public records.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_preserved_user_field_presence(mut self) -> Self {
        self.preserve_undefined_user_fields = true;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_database_id_policy(
        mut self,
        policy: crate::config::AdvancedDatabaseConfig,
    ) -> Self {
        self.database_ids = Some(policy);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_sso_provider_fields(mut self, fields: crate::field_policy::SessionFields) -> Self {
        self.sso_fields = Arc::new(fields);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_verification_config(mut self, config: crate::config::VerificationConfig) -> Self {
        self.verification = Arc::new(config);
        self
    }

    fn uses_serial_ids(&self) -> bool {
        self.database_ids
            .as_ref()
            .is_some_and(crate::config::AdvancedDatabaseConfig::serial_ids)
    }

    fn generate_model_id(&self, model: &'static str) -> AuthResult<String> {
        let Some(policy) = &self.database_ids else {
            return Ok(uuid::Uuid::new_v4().to_string());
        };
        if !policy.serial_ids() {
            return Ok(policy
                .generated_id(model)?
                .unwrap_or_else(|| crate::utils::id::generate_id(32)));
        }

        let floor = match model {
            "user" => self
                .lock()?
                .users
                .iter()
                .filter_map(|(id, _)| id.serial_value())
                .max(),
            "verification" => self
                .lock()?
                .verifications
                .keys()
                .filter_map(|id| id.parse::<u64>().ok())
                .max(),
            "jwks" => self
                .lock()?
                .jwks
                .keys()
                .filter_map(|id| id.parse::<u64>().ok())
                .max(),
            "organization" => max_serial(self.organization_state()?.organizations.keys()),
            "invitation" => max_serial(self.organization_state()?.invitations.keys()),
            "member" => max_serial(self.organization_state()?.members.keys()),
            "subscription" => max_serial(self.lock()?.subscriptions.keys()),
            _ => None,
        };
        let mut counters = self
            .serial_ids
            .lock()
            .map_err(|_| AuthError::internal("In-memory serial ID state poisoned"))?;
        let last = counters.entry(model).or_default();
        *last = (*last)
            .max(floor.unwrap_or(0))
            .checked_add(1)
            .filter(|value| *value <= 9_007_199_254_740_991)
            .ok_or_else(|| {
                AuthError::internal("In-memory serial ID exceeds the safe integer range")
            })?;
        Ok(last.to_string())
    }

    fn organization_state(&self) -> AuthResult<MutexGuard<'_, OrganizationState>> {
        self.organizations
            .lock()
            .map_err(|_| AuthError::internal("No-database organization state poisoned"))
    }

    fn lock(&self) -> AuthResult<MutexGuard<'_, IdentityState>> {
        self.state
            .lock()
            .map_err(|_| AuthError::internal("No-database identity state poisoned"))
    }
}

fn max_serial<'a>(ids: impl Iterator<Item = &'a String>) -> Option<u64> {
    ids.filter_map(|id| id.parse::<u64>().ok()).max()
}

fn insert_record<T: Clone>(
    records: &mut IndexMap<String, T>,
    id: String,
    record: T,
    model: &str,
) -> AuthResult<T> {
    let indexmap::map::Entry::Vacant(slot) = records.entry(id) else {
        return Err(crate::DatabaseError::Constraint(format!("duplicate key for {model}")).into());
    };
    _ = slot.insert(record.clone());
    Ok(record)
}
