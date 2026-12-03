use crate::{AuthError, AuthResult};
use std::collections::{HashMap, HashSet};

/// Physical layout of the bundled API-key model.
///
/// Field keys use Better Auth names such as `referenceId`. The plugin's
/// public API continues to use logical field names.
#[derive(Clone, Debug)]
pub struct ApiKeyDatabaseConfig {
    pub table_name: String,
    pub columns: HashMap<String, String>,
}

impl Default for ApiKeyDatabaseConfig {
    fn default() -> Self {
        Self {
            table_name: "apikey".into(),
            columns: HashMap::new(),
        }
    }
}

impl ApiKeyDatabaseConfig {
    pub(crate) const TABLE: &str = "apikey";
    const FIELDS: &[&str] = &[
        "configId",
        "name",
        "start",
        "referenceId",
        "prefix",
        "key",
        "refillInterval",
        "refillAmount",
        "lastRefillAt",
        "enabled",
        "rateLimitEnabled",
        "rateLimitTimeWindow",
        "rateLimitMax",
        "requestCount",
        "remaining",
        "lastRequest",
        "expiresAt",
        "createdAt",
        "updatedAt",
        "permissions",
        "metadata",
    ];

    /// Resolve a logical API-key field to the effective storage column.
    #[must_use]
    pub fn column<'a>(&'a self, field: &'a str) -> &'a str {
        self.columns.get(field).map_or(field, String::as_str)
    }

    /// Validate the mapping before issuing DDL or enabling it for queries.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown fields or invalid or duplicate identifiers.
    pub fn validate(&self) -> AuthResult<()> {
        let valid = |name: &str| !name.is_empty() && !name.contains('\0');
        if !valid(&self.table_name)
            || self
                .columns
                .keys()
                .any(|field| !Self::FIELDS.contains(&field.as_str()))
        {
            return Err(AuthError::config("Invalid API key storage mapping"));
        }
        let mut physical = HashSet::from(["id"]);
        for field in Self::FIELDS {
            let column = self.column(field);
            if !valid(column) || !physical.insert(column) {
                return Err(AuthError::config("Invalid API key storage column"));
            }
        }
        Ok(())
    }
}
