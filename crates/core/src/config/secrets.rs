use crate::AuthError;
use crate::utils::javascript::{parse_nonnegative_decimal_prefix, trim};
use indexmap::IndexMap;

pub(super) const DEFAULT_SECRET: &str = "better-auth-secret-12345678901234567890";
const MAX_SAFE_VERSION: u64 = 9_007_199_254_740_991;

/// Versioned persistence keys. New ciphertext uses the current version;
/// retained versions read existing ciphertext without rewriting it. Removing
/// a retained version retires it immediately. Signed cookies use only the
/// current key and are invalidated when that key changes.
#[derive(Clone)]
pub struct ManagedSecrets {
    current_version: u64,
    keys: IndexMap<u64, String>,
    legacy_secret: Option<String>,
}

impl ManagedSecrets {
    #[must_use]
    pub fn new(version: u64, secret: impl Into<String>) -> Self {
        Self {
            current_version: version,
            keys: IndexMap::from([(version, secret.into())]),
            legacy_secret: None,
        }
    }

    /// Build a key ring whose first entry supplies the current key.
    ///
    /// # Errors
    /// Rejects empty key rings, duplicate versions, invalid versions and empty keys.
    pub fn from_ordered_entries(
        entries: impl IntoIterator<Item = (u64, String)>,
    ) -> Result<Self, AuthError> {
        let mut keys = IndexMap::new();
        for (version, key) in entries {
            if version > MAX_SAFE_VERSION {
                return Err(AuthError::config(format!(
                    "Invalid version {version} in `secrets`. Version must be a non-negative integer."
                )));
            }
            if key.is_empty() {
                return Err(AuthError::config(format!(
                    "Empty secret value for version {version} in `secrets`."
                )));
            }
            if keys.insert(version, key).is_some() {
                return Err(AuthError::config(format!(
                    "Duplicate version {version} in `secrets`. Each version must be unique."
                )));
            }
        }
        let current_version = keys
            .first()
            .map(|(version, _)| *version)
            .ok_or_else(|| AuthError::config("`secrets` array must contain at least one entry."))?;
        Ok(Self {
            current_version,
            keys,
            legacy_secret: None,
        })
    }

    /// Admit a configured version written as a decimal integer or decimal string.
    ///
    /// # Errors
    /// Rejects invalid, negative and out-of-range versions.
    pub fn parse_entry_version(value: &crate::utils::json::JsValue) -> Result<u64, AuthError> {
        let string = value.coerce_js_string().map_err(AuthError::config)?;
        let value = string.as_str().unwrap_or_default();
        parse_nonnegative_decimal_prefix(value)
            .filter(|version| *version <= MAX_SAFE_VERSION && version.to_string() == trim(value))
            .ok_or_else(|| {
                AuthError::config(format!(
                    "Invalid version {value} in `secrets`. Version must be a non-negative integer."
                ))
            })
    }

    /// Parse the `BETTER_AUTH_SECRETS` value into its ordered version and key entries.
    ///
    /// # Errors
    /// Rejects malformed entries without including key material in the error.
    pub fn parse_env_entries(value: Option<&str>) -> Result<Option<Vec<(u64, String)>>, AuthError> {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let entries = value.split(',').enumerate().map(|(index, entry)| {
            let position = index + 1;
            let (version, key) = trim(entry).split_once(':').ok_or_else(|| AuthError::config(
                format!("Invalid BETTER_AUTH_SECRETS entry at position {position}. Expected format: \"<version>:<secret>\""),
            ))?;
            let version = parse_nonnegative_decimal_prefix(version).ok_or_else(|| AuthError::config(
                format!("Invalid version in BETTER_AUTH_SECRETS entry at position {position}. Version must be a non-negative integer."),
            ))?;
            let key = trim(key);
            if key.is_empty() {
                return Err(AuthError::config(format!(
                    "Empty secret value for version {version} in BETTER_AUTH_SECRETS."
                )));
            }
            Ok((version, key.to_owned()))
        }).collect::<Result<_, _>>()?;
        Ok(Some(entries))
    }

    /// Use an explicit prior unversioned key to read existing encrypted data.
    #[must_use]
    pub fn with_legacy_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        self.legacy_secret = (!secret.is_empty() && secret != DEFAULT_SECRET).then_some(secret);
        self
    }

    #[must_use]
    pub fn legacy_secret(&self) -> Option<&str> {
        self.legacy_secret.as_deref()
    }

    /// Retain a previous version for reads. Replacing the current version's
    /// key changes its key material; it does not change the selected version.
    #[must_use]
    pub fn retain(mut self, version: u64, secret: impl Into<String>) -> Self {
        _ = self.keys.insert(version, secret.into());
        self
    }

    /// Retire a reader. The current version cannot be retired; rotate by
    /// constructing a new configuration with a new current version instead.
    #[must_use]
    pub fn retire(mut self, version: u64) -> Self {
        if version != self.current_version {
            _ = self.keys.shift_remove(&version);
        }
        self
    }

    #[must_use]
    pub const fn current_version(&self) -> u64 {
        self.current_version
    }

    #[must_use]
    pub fn current_secret(&self) -> &str {
        self.key(self.current_version).unwrap_or_default()
    }

    #[must_use]
    pub fn key(&self, version: u64) -> Option<&str> {
        self.keys.get(&version).map(String::as_str)
    }

    pub fn verification_secrets(&self) -> impl Iterator<Item = &str> {
        self.keys.values().map(String::as_str)
    }

    /// Read encrypted values through retained keys, then a distinct legacy key.
    pub fn encryption_readers(&self) -> impl Iterator<Item = &str> {
        self.verification_secrets().chain(
            self.legacy_secret()
                .filter(|legacy| !self.keys.values().any(|key| key.as_str() == *legacy)),
        )
    }

    /// # Errors
    /// Rejects invalid versions and empty keys. Short current keys produce a warning.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self
            .keys
            .iter()
            .any(|(version, key)| *version > MAX_SAFE_VERSION || key.is_empty())
        {
            return Err(AuthError::config(
                "Secret versions must be safe nonnegative integers with nonempty keys",
            ));
        }
        let (length, entropy) = super::secret_strength(self.current_secret());
        if length < 32 {
            tracing::warn!(
                "[better-auth] Warning: the current secret (version {}) should be at least 32 characters long for adequate security.",
                self.current_version
            );
        }
        if entropy < 120.0 {
            tracing::warn!(
                "[better-auth] Warning: the current secret appears low-entropy. Use a randomly generated secret for production."
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthConfig;

    #[test]
    fn managed_secrets_accept_nonempty_short_current_keys() {
        for secret in ["x", "short", "🔑"] {
            let secrets = ManagedSecrets::new(2, secret).retain(1, "old");
            assert!(secrets.validate().is_ok());
            let config = AuthConfig::default().managed_secrets(secrets);
            assert!(config.validate().is_ok());
            assert_eq!(config.current_secret(), secret);
            assert_eq!(
                config.verification_secrets().collect::<Vec<_>>(),
                [secret, "old"]
            );
        }
        assert!(ManagedSecrets::new(2, "").validate().is_err());
        assert!(
            ManagedSecrets::new(2, "current")
                .retain(1, "")
                .validate()
                .is_err()
        );
        assert!(
            ManagedSecrets::new(9_007_199_254_740_992, "key")
                .validate()
                .is_err()
        );
    }
}

impl std::fmt::Debug for ManagedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedSecrets")
            .field("current_version", &self.current_version)
            .field("versions", &self.keys.keys())
            .finish_non_exhaustive()
    }
}
