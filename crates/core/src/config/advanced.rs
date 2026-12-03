use crate::AuthError;
use crate::config::{DatabaseIdStrategy, HashMap};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl std::fmt::Display for SameSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => f.write_str("Strict"),
            Self::Lax => f.write_str("Lax"),
            Self::None => f.write_str("None"),
        }
    }
}

/// Advanced configuration options (mirrors TS `advanced` block).
#[derive(Debug, Clone, Default)]
pub struct AdvancedConfig {
    /// Trust forwarded host/protocol for URL resolution. Enable only behind a
    /// proxy that replaces client-supplied forwarding headers. Defaults to false.
    pub trust_forwarded_host: bool,

    /// IP address extraction configuration.
    pub ip_address: IpAddressConfig,

    /// Explicit CSRF override. `None` preserves the pinned compatibility behavior
    /// where disabling all origin checks also disables first-login CSRF checks.
    pub disable_csrf_check: Option<bool>,

    /// If `true`, callback / redirect target origin validation is skipped.
    ///
    /// This mirrors Better Auth TS `advanced.disableOriginCheck`.
    /// Request-origin validation is also skipped. First-login Fetch Metadata
    /// checks remain enabled when `disable_csrf_check` is explicitly `Some(false)`.
    pub disable_origin_check: bool,

    /// Skip origin validation for a literal path and its descendants. This does
    /// not disable first-login cross-site navigation protection.
    pub disable_origin_check_paths: Vec<String>,

    /// Keep origin validation enabled when the host declares a Better Auth test environment.
    /// An explicit [`disable_origin_check(false)`](super::AuthConfig::disable_origin_check)
    /// also enables this override.
    pub enforce_origin_check_in_test_environment: bool,

    /// Admit trailing slashes while resolving the original registered endpoint.
    pub skip_trailing_slashes: bool,

    /// Select the secure cookie name prefix and initial Secure attribute.
    /// None uses the configured base URL protocol. Attribute overrides do not
    /// change this choice; the serializer enforces Secure for reserved prefixes.
    pub use_secure_cookies: Option<bool>,

    /// Cross-subdomain cookie sharing configuration.
    pub cross_sub_domain_cookies: Option<CrossSubDomainConfig>,

    /// Per-cookie-name overrides (name, attributes, prefix).
    ///
    /// Keys are the *logical* cookie names (e.g. `"session_token"`,
    /// `"csrf_token"`). Values specify the attributes to override.
    pub cookies: HashMap<String, CookieOverride>,

    /// Default cookie attributes applied to *every* cookie the library sets
    /// (individual overrides in `cookies` take precedence).
    pub default_cookie_attributes: CookieAttributes,

    /// Optional prefix prepended to every cookie name (e.g. `"myapp"` →
    /// `"myapp.session_token"`).
    pub cookie_prefix: Option<String>,

    /// Database-related advanced options.
    pub database: AdvancedDatabaseConfig,
}

/// IP-address extraction configuration.
#[derive(Debug, Clone)]
pub struct IpAddressConfig {
    /// Ordered list of headers to check for the client IP.
    /// Defaults to `["x-forwarded-for"]`. Header names are case insensitive.
    pub headers: Vec<String>,

    /// IP addresses or CIDRs removed from the right of a forwarded chain.
    /// Invalid entries are ignored. Without valid entries, only a single
    /// address is admitted. Deployments must prevent clients bypassing the
    /// proxy and supplying their own trusted forwarding headers.
    pub trusted_proxies: Vec<String>,

    /// IPv6 grouping prefix; defaults to 64. Fractional values are floored,
    /// negative values become zero, and values at least 128 or NaN preserve
    /// the full address. IPv4-mapped addresses use IPv4 grouping.
    pub ipv6_subnet: f64,

    /// Fall back to localhost when no configured header resolves an address.
    /// Defaults to true for `NODE_ENV` dev/development/test or a truthy TEST
    /// environment flag. Applications may configure this explicitly.
    pub localhost_fallback: bool,

    /// If `true`, IP tracking is entirely disabled (no IP stored in sessions).
    pub disable_ip_tracking: bool,
}

/// Configuration for sharing cookies across sub-domains.
#[derive(Debug, Clone, Default)]
pub struct CrossSubDomainConfig {
    /// Explicit cookie domain (e.g. `".example.com"`). An empty value infers
    /// the hostname of the configured or request-resolved base URL, without a port.
    pub domain: String,
}

/// Overridable cookie attributes.
#[derive(Debug, Clone, Default)]
pub struct CookieAttributes {
    /// Override `Secure` flag.
    pub secure: Option<bool>,
    /// Override `HttpOnly` flag.
    pub http_only: Option<bool>,
    /// Override `SameSite` policy.
    pub same_site: Option<SameSite>,
    /// Override `Path`.
    pub path: Option<String>,
    /// Override `Max-Age` (seconds).
    pub max_age: Option<f64>,
    /// Explicit expiry, checked at emission against the published 400-day limit.
    pub expires: Option<chrono::DateTime<chrono::Utc>>,
    /// Emit the published `Partitioned` attribute after `SameSite`.
    pub partitioned: Option<bool>,
    /// Override cookie `Domain`.
    pub domain: Option<String>,
}

/// Per-cookie override entry.
#[derive(Debug, Clone, Default)]
pub struct CookieOverride {
    /// Custom name to use instead of the logical name.
    pub name: Option<String>,
    /// Attribute overrides for this cookie.
    pub attributes: CookieAttributes,
}

/// Physical storage policy for the bundled two-factor model.
#[derive(Debug, Clone)]
pub struct TwoFactorDatabaseConfig {
    pub table_name: String,
    /// Canonical ``snake_case`` column names mapped to application-owned columns.
    pub columns: std::collections::HashMap<String, String>,
}

/// Database-related advanced options.
#[derive(Debug, Clone)]
pub struct AdvancedDatabaseConfig {
    /// Check the live database schema before HTTP and direct API dispatch.
    /// The default checks supported adapters and logs skipped checks at debug level.
    /// Explicitly enabling the check raises skipped checks to warning level.
    pub validate_schema: Option<bool>,
    /// Default `LIMIT` for "find many" queries.
    pub default_find_many_limit: usize,
    /// Optional JavaScript-number limit. The adapter applies its native paging semantics.
    pub source_default_find_many_limit: Option<f64>,

    /// PostgreSQL namespace for every auth relation; does not change ``search_path``.
    pub schema_name: Option<String>,

    /// Optional physical table and column mapping for two-factor credentials.
    pub two_factor: Option<TwoFactorDatabaseConfig>,

    /// Optional physical table and column mapping for durable SSO providers.
    pub sso_provider: Option<SsoProviderDatabaseConfig>,

    /// Optional physical table and column mapping for bundled API keys.
    pub api_key: Option<super::ApiKeyDatabaseConfig>,

    /// Declared provider fields, including input/output policy and physical names.
    pub sso_provider_fields: crate::field_policy::SessionFields,

    /// Use persistent serial identifiers when no explicit generation strategy is set.
    /// Numeric invitation IDs require email verification by default.
    pub use_number_id: bool,

    /// Override the model default for every adapter-created identifier.
    pub generate_id: Option<DatabaseIdStrategy>,
}

/// A row limit from a Rust setting or a JavaScript configuration.
#[derive(Clone, Copy, Debug)]
pub enum FindManyLimit {
    Integer(usize),
    Number(f64),
}

impl FindManyLimit {
    #[must_use]
    pub const fn as_number(self) -> f64 {
        match self {
            Self::Integer(value) => crate::utils::javascript::number_from_usize(value),
            Self::Number(value) => value,
        }
    }

    /// Apply the in-memory adapter's `slice(0, limit)` semantics.
    #[must_use]
    pub fn slice_end(self, length: usize) -> usize {
        match self {
            Self::Integer(value) => value.min(length),
            Self::Number(value) => crate::utils::javascript::slice_index(value, length),
        }
    }

    pub(crate) fn collect<T>(self, rows: impl Iterator<Item = T>) -> Vec<T> {
        match self {
            Self::Integer(limit) => rows.take(limit).collect(),
            Self::Number(_) => {
                let mut rows: Vec<_> = rows.collect();
                rows.truncate(self.slice_end(rows.len()));
                rows
            }
        }
    }
}

impl AdvancedDatabaseConfig {
    #[must_use]
    pub const fn find_many_limit(&self) -> FindManyLimit {
        match self.source_default_find_many_limit {
            Some(value) => FindManyLimit::Number(value),
            None => FindManyLimit::Integer(self.default_find_many_limit),
        }
    }
}

impl Default for IpAddressConfig {
    fn default() -> Self {
        let node_environment = std::env::var("NODE_ENV").ok();
        Self {
            headers: vec!["x-forwarded-for".to_owned()],
            trusted_proxies: Vec::new(),
            ipv6_subnet: 64.0,
            localhost_fallback: matches!(node_environment.as_deref(), Some("dev" | "development"))
                || super::node_environment_is_test(node_environment.as_deref()),
            disable_ip_tracking: false,
        }
    }
}

impl Default for AdvancedDatabaseConfig {
    fn default() -> Self {
        Self {
            validate_schema: None,
            default_find_many_limit: 100,
            source_default_find_many_limit: None,
            schema_name: None,
            two_factor: None,
            sso_provider: None,
            api_key: None,
            sso_provider_fields: crate::field_policy::SessionFields::default(),
            use_number_id: false,
            generate_id: None,
        }
    }
}

impl TwoFactorDatabaseConfig {
    /// DDL used to migrate the bundled factor model to its configured physical layout.
    pub fn migration_statements(&self) -> crate::AuthResult<Vec<String>> {
        const COLUMNS: &[&str] = &[
            "id",
            "secret",
            "backup_codes",
            "user_id",
            "verified",
            "failed_verification_count",
            "locked_until",
        ];
        if self.table_name.is_empty()
            || self
                .columns
                .iter()
                .any(|(name, column)| !COLUMNS.contains(&name.as_str()) || column.is_empty())
        {
            return Err(AuthError::config("Invalid two-factor storage mapping"));
        }
        let quote = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
        let table = quote(&self.table_name);
        let mut sql = Vec::new();
        if self.table_name != "twoFactor" {
            sql.push(format!("ALTER TABLE \"twoFactor\" RENAME TO {table}"));
        }
        for name in COLUMNS {
            if let Some(column) = self
                .columns
                .get(*name)
                .filter(|column| column.as_str() != two_factor_column(name))
            {
                sql.push(format!(
                    "ALTER TABLE {table} RENAME COLUMN {} TO {}",
                    quote(two_factor_column(name)),
                    quote(column)
                ));
            }
        }
        Ok(sql)
    }
}

/// Physical column name in Better Auth's default two-factor table.
pub(crate) fn two_factor_column(name: &str) -> &str {
    match name {
        "backup_codes" => "backupCodes",
        "user_id" => "userId",
        "failed_verification_count" => "failedVerificationCount",
        "locked_until" => "lockedUntil",
        name => name,
    }
}

/// Physical storage policy for the bundled SSO provider model.
#[derive(Debug, Clone)]
pub struct SsoProviderDatabaseConfig {
    pub table_name: String,
    /// Canonical `snake_case` names mapped to application-owned column names.
    pub columns: std::collections::HashMap<String, String>,
}
impl Default for SsoProviderDatabaseConfig {
    fn default() -> Self {
        Self {
            table_name: "ssoProvider".into(),
            columns: std::collections::HashMap::default(),
        }
    }
}
impl SsoProviderDatabaseConfig {
    /// Resolve the reference adapter's additional predicate-name mapping pass.
    /// Physical names matching canonical fields are treated as logical names again.
    #[must_use]
    pub fn predicate_field<'a>(&'a self, field: &'a str) -> &'a str {
        let physical = self
            .columns
            .iter()
            .find(|(name, _)| sso_provider_column(name) == field)
            .map_or(field, |(_, physical)| physical.as_str());
        if [
            "id",
            "issuer",
            "domain",
            "providerId",
            "userId",
            "organizationId",
            "oidcConfig",
            "samlConfig",
            "domainVerified",
        ]
        .contains(&physical)
        {
            physical
        } else {
            field
        }
    }

    /// Return the changed columns as canonical and configured SQL identifiers.
    ///
    /// # Errors
    /// Returns an error for an empty table or column name or an unknown logical column.
    pub fn column_renames(&self) -> crate::AuthResult<Vec<(&str, &str)>> {
        const COLUMNS: &[&str] = &[
            "id",
            "issuer",
            "domain",
            "provider_id",
            "user_id",
            "organization_id",
            "oidc_config",
            "saml_config",
            "domain_verified",
        ];
        if self.table_name.is_empty()
            || self
                .columns
                .iter()
                .any(|(name, column)| !COLUMNS.contains(&name.as_str()) || column.is_empty())
        {
            return Err(AuthError::config("Invalid SSO provider storage mapping"));
        }
        Ok(COLUMNS
            .iter()
            .filter_map(|name| {
                let canonical = sso_provider_column(name);
                self.columns
                    .get(*name)
                    .map(String::as_str)
                    .filter(|physical| *physical != canonical)
                    .map(|physical| (canonical, physical))
            })
            .collect())
    }

    /// Rename the bundled provider relation and its configured columns atomically.
    pub fn migration_statements(&self) -> crate::AuthResult<Vec<String>> {
        let renames = self.column_renames()?;
        let quote = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
        let table = quote(&self.table_name);
        let mut sql = Vec::new();
        if self.table_name != "ssoProvider" {
            sql.push(format!("ALTER TABLE \"ssoProvider\" RENAME TO {table}"));
        }
        let nonce = uuid::Uuid::new_v4();
        let mut destinations = Vec::new();
        for (index, (canonical, column)) in renames.into_iter().enumerate() {
            let temporary = format!("__alibi_sso_{nonce}_{index}");
            sql.push(format!(
                "ALTER TABLE {table} RENAME COLUMN {} TO {}",
                quote(canonical),
                quote(&temporary)
            ));
            destinations.push((temporary, column));
        }
        for (temporary, column) in destinations {
            sql.push(format!(
                "ALTER TABLE {table} RENAME COLUMN {} TO {}",
                quote(&temporary),
                quote(column)
            ));
        }
        Ok(sql)
    }
}
pub(crate) fn sso_provider_column(name: &str) -> &str {
    match name {
        "provider_id" => "providerId",
        "user_id" => "userId",
        "organization_id" => "organizationId",
        "oidc_config" => "oidcConfig",
        "saml_config" => "samlConfig",
        "domain_verified" => "domainVerified",
        name => name,
    }
}
