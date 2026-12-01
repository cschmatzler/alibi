use super::CacheAdapter;
use crate::error::{AuthError, AuthResult};
use async_trait::async_trait;
use chrono::Duration;
use redis::{Client, Commands, Connection, RedisError};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct RedisAdapter {
    client: Client,
    key_prefix: Option<String>,
    supports_getdel: AtomicBool,
    better_auth_compatible: bool,
}

impl std::fmt::Debug for RedisAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisAdapter").finish_non_exhaustive()
    }
}

fn failed(action: &str, error: &RedisError) -> AuthError {
    AuthError::internal(format!("Redis {action} error: {error}"))
}

impl RedisAdapter {
    /// Create a Redis cache adapter from a URL.
    ///
    /// # Errors
    ///
    /// Returns an error when the Redis URL is invalid.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "preserve the public async constructor API"
    )]
    pub async fn new(redis_url: &str) -> Result<Self, RedisError> {
        let client = Client::open(redis_url)?;
        Ok(Self {
            client,
            key_prefix: None,
            supports_getdel: AtomicBool::new(true),
            better_auth_compatible: false,
        })
    }

    /// Use the namespace, expiration defaults, and string decoding of
    /// `@better-auth/redis-storage`.
    ///
    /// This constructor accepts an application-owned client. Use `with_key_prefix`
    /// when the corresponding TypeScript store uses a custom namespace.
    #[must_use]
    pub fn from_better_auth_client(client: Client) -> Self {
        Self {
            client,
            key_prefix: Some("better-auth:".into()),
            supports_getdel: AtomicBool::new(true),
            better_auth_compatible: true,
        }
    }

    /// Scope keys to a Redis namespace. Use `better-auth:` to share an
    /// upstream store configured with its default prefix.
    #[must_use]
    pub fn with_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    /// List keys in this adapter's namespace, with the prefix removed.
    ///
    /// # Errors
    /// Returns a Redis connection or scan error.
    pub fn list_keys(&self) -> AuthResult<Vec<String>> {
        let mut connection = self.connection()?;
        let mut keys = indexmap::IndexSet::new();
        let prefix = self.key_prefix.as_deref().unwrap_or_default().as_bytes();
        self.scan(&mut connection, |_, page| {
            for key in page {
                if let Some(key) = key.strip_prefix(prefix) {
                    _ = keys.insert(String::from_utf8_lossy(key).into_owned());
                }
            }
            Ok(())
        })?;
        Ok(keys.into_iter().collect())
    }

    /// Increment a counter using a Better Auth numeric TTL in seconds.
    ///
    /// # Errors
    /// Rejects nonpositive, fractional, and nonfinite values before contacting
    /// Redis. Also returns Redis connection and script execution failures.
    pub fn increment_seconds(&self, key: &str, ttl: f64) -> AuthResult<f64> {
        if !ttl.is_finite() || ttl <= 0.0 || ttl.fract() != 0.0 {
            return Err(AuthError::internal(
                "Redis storage increment ttl must be a positive integer",
            ));
        }
        // ioredis sends a JavaScript number's decimal string. Keep the same
        // Redis-side range checks and script effects for large numeric inputs.
        self.increment_counter(key, ryu_js::Buffer::new().format_finite(ttl))
    }

    /// Store a string using a Better Auth numeric TTL in seconds.
    ///
    /// Omitted, nonpositive, and NaN TTLs store a persistent value. Redis
    /// validates positive TTLs using its normal SETEX rules.
    ///
    /// # Errors
    /// Returns Redis connection or write errors.
    pub fn set_seconds(&self, key: &str, value: &str, ttl: Option<f64>) -> AuthResult<()> {
        let mut connection = self.connection()?;
        let key = self.key(key);
        match ttl.filter(|seconds| *seconds > 0.0) {
            Some(seconds) => redis::cmd("SETEX")
                .arg(key.as_ref())
                .arg(ryu_js::Buffer::new().format(seconds))
                .arg(value)
                .query(&mut connection),
            None => connection.set(key.as_ref(), value),
        }
        .map_err(|error| failed("set", &error))
    }

    fn decode_value(&self, value: redis::Value) -> Result<Option<String>, RedisError> {
        match value {
            redis::Value::BulkString(bytes) if self.better_auth_compatible => {
                Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
            }
            value => redis::from_redis_value(value).map_err(RedisError::from),
        }
    }

    fn increment_counter(&self, key: &str, ttl: impl redis::ToRedisArgs) -> AuthResult<f64> {
        let mut connection = self
            .client
            .get_connection()
            .map_err(|_| AuthError::internal("Redis counter connection failed"))?;
        redis::Script::new(
            "local count = redis.call('INCR', KEYS[1]); if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]); end; return count",
        )
        .key(self.key(key).as_ref())
        .arg(ttl)
        .invoke(&mut connection)
        .map_err(|_| AuthError::internal("Redis counter increment failed"))
    }

    fn connection(&self) -> AuthResult<Connection> {
        self.client
            .get_connection()
            .map_err(|error| AuthError::internal(format!("Redis connection error: {error}")))
    }

    fn key<'a>(&self, key: &'a str) -> Cow<'a, str> {
        self.key_prefix
            .as_ref()
            .map_or(Cow::Borrowed(key), |prefix| {
                Cow::Owned(format!("{prefix}{key}"))
            })
    }

    fn scan(
        &self,
        connection: &mut Connection,
        mut consume: impl FnMut(&mut Connection, Vec<Vec<u8>>) -> AuthResult<()>,
    ) -> AuthResult<()> {
        let mut pattern = String::new();
        if let Some(prefix) = &self.key_prefix {
            for character in prefix.chars() {
                if matches!(character, '\\' | '*' | '?' | '[' | ']') {
                    pattern.push('\\');
                }
                pattern.push(character);
            }
        }
        pattern.push('*');
        let mut cursor = 0_u64;
        loop {
            let (next, page): (u64, Vec<Vec<u8>>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100)
                .query(connection)
                .map_err(|error| failed("scan", &error))?;
            if !page.is_empty() {
                consume(connection, page)?;
            }
            if next == 0 {
                return Ok(());
            }
            cursor = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires an isolated Redis instance in BETTER_AUTH_TEST_REDIS_URL"]
    async fn scoping_redis_keys_uses_the_prefix_literally() -> AuthResult<()> {
        let url = std::env::var("BETTER_AUTH_TEST_REDIS_URL")
            .map_err(|_| AuthError::config("isolated Redis URL is required"))?;
        let create = |error: RedisError| failed("initialize", &error);
        let adapter = RedisAdapter::new(&url)
            .await
            .map_err(create)?
            .with_key_prefix("tenant*[a]?:");
        let raw = RedisAdapter::new(&url).await.map_err(create)?;
        raw.set_without_expiry("tenantZZaX:foreign", "keep").await?;
        for index in 0..160 {
            adapter
                .set_without_expiry(&index.to_string(), "local")
                .await?;
        }
        adapter
            .set("one-use", "consume", Duration::hours(1))
            .await?;
        assert_eq!(
            raw.get("tenant*[a]?:one-use").await?.as_deref(),
            Some("consume")
        );
        assert_eq!(
            adapter.get_and_delete("one-use").await?.as_deref(),
            Some("consume")
        );
        assert!(!adapter.exists("one-use").await?);
        assert_eq!(adapter.list_keys()?.len(), 160);
        let ttl = std::time::Duration::from_secs(60);
        assert_eq!(
            adapter.increment("counter", ttl).await?.to_bits(),
            1.0_f64.to_bits()
        );
        assert_eq!(
            adapter.increment("counter", ttl).await?.to_bits(),
            2.0_f64.to_bits()
        );
        assert_eq!(raw.get("tenant*[a]?:counter").await?.as_deref(), Some("2"));
        adapter.clear().await?;
        assert!(adapter.list_keys()?.is_empty());
        assert_eq!(
            raw.get("tenantZZaX:foreign").await?.as_deref(),
            Some("keep")
        );
        raw.delete("tenantZZaX:foreign").await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires an isolated Redis instance in BETTER_AUTH_TEST_REDIS_URL"]
    async fn better_auth_namespace_and_ttl_defaults() -> AuthResult<()> {
        let url = std::env::var("BETTER_AUTH_TEST_REDIS_URL")
            .map_err(|_| AuthError::config("isolated Redis URL is required"))?;
        let client = Client::open(url).map_err(|error| failed("initialize", &error))?;
        let adapter = RedisAdapter::from_better_auth_client(client);
        adapter.set("zero", "zero", Duration::zero()).await?;
        adapter
            .set("negative", "negative", Duration::seconds(-1))
            .await?;
        adapter
            .set("positive", "positive", Duration::seconds(60))
            .await?;
        let mut redis = adapter.connection()?;
        for key in ["zero", "negative"] {
            let stored = format!("better-auth:{key}");
            assert_eq!(
                redis
                    .get::<_, String>(&stored)
                    .map_err(|error| failed("get", &error))?,
                key
            );
            assert_eq!(
                redis
                    .ttl::<_, i64>(stored)
                    .map_err(|error| failed("ttl", &error))?,
                -1
            );
        }
        let ttl: i64 = redis
            .ttl("better-auth:positive")
            .map_err(|error| failed("ttl", &error))?;
        assert!((1..=60).contains(&ttl));
        assert!(
            adapter
                .set("fractional", "", Duration::milliseconds(1500))
                .await
                .is_err()
        );
        adapter.clear().await?;
        assert!(adapter.list_keys()?.is_empty());
        Ok(())
    }
}

#[async_trait]
impl CacheAdapter for RedisAdapter {
    async fn set(&self, key: &str, value: &str, expires_in: Duration) -> AuthResult<()> {
        if self.better_auth_compatible {
            if expires_in <= Duration::zero() {
                return self.set_without_expiry(key, value).await;
            }
            if expires_in.subsec_nanos() != 0 {
                return Err(AuthError::internal(
                    "Redis expiration must be a whole number of seconds",
                ));
            }
        }
        let seconds = u64::try_from(expires_in.num_seconds())
            .map_err(|_| AuthError::internal("Redis set_ex requires non-negative TTL"))?;
        self.connection()?
            .set_ex::<_, _, ()>(self.key(key).as_ref(), value, seconds)
            .map_err(|error| failed("set", &error))
    }

    async fn set_without_expiry(&self, key: &str, value: &str) -> AuthResult<()> {
        self.connection()?
            .set::<_, _, ()>(self.key(key).as_ref(), value)
            .map_err(|error| failed("set", &error))
    }

    async fn get(&self, key: &str) -> AuthResult<Option<String>> {
        self.connection()?
            .get(self.key(key).as_ref())
            .and_then(|value| self.decode_value(value))
            .map_err(|error| failed("get", &error))
    }

    async fn delete(&self, key: &str) -> AuthResult<()> {
        _ = self
            .connection()?
            .del::<_, usize>(self.key(key).as_ref())
            .map_err(|error| failed("delete", &error))?;
        Ok(())
    }

    async fn get_and_delete(&self, key: &str) -> AuthResult<Option<String>> {
        let mut conn = self.connection()?;
        let key = self.key(key);
        if self.supports_getdel.load(Ordering::Relaxed) {
            match redis::cmd("GETDEL").arg(key.as_ref()).query(&mut conn) {
                Ok(value) => {
                    return self
                        .decode_value(value)
                        .map_err(|error| failed("consume", &error));
                }
                Err(error)
                    if error
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("unknown command") =>
                {
                    self.supports_getdel.store(false, Ordering::Relaxed);
                }
                Err(error) => return Err(failed("consume", &error)),
            }
        }
        redis::Script::new(
            "local value = redis.call('GET', KEYS[1]); if value ~= false then redis.call('DEL', KEYS[1]); end; return value",
        )
        .key(key.as_ref())
        .invoke(&mut conn)
        .and_then(|value| self.decode_value(value))
        .map_err(|error| failed("consume", &error))
    }

    async fn increment(&self, key: &str, expires_in: std::time::Duration) -> AuthResult<f64> {
        if expires_in.is_zero() || expires_in.subsec_nanos() != 0 {
            return Err(AuthError::internal(
                "Redis counter TTL must be a positive integer number of seconds",
            ));
        }
        self.increment_counter(key, expires_in.as_secs())
    }

    async fn exists(&self, key: &str) -> AuthResult<bool> {
        self.connection()?
            .exists(self.key(key).as_ref())
            .map_err(|error| failed("exists", &error))
    }

    async fn expire(&self, key: &str, expires_in: Duration) -> AuthResult<()> {
        _ = self
            .connection()?
            .expire::<_, bool>(self.key(key).as_ref(), expires_in.num_seconds())
            .map_err(|error| failed("expire", &error))?;
        Ok(())
    }

    async fn clear(&self) -> AuthResult<()> {
        let mut connection = self.connection()?;
        if self.key_prefix.is_none() {
            return redis::cmd("FLUSHDB")
                .query(&mut connection)
                .map_err(|error| failed("flushdb", &error));
        }
        self.scan(&mut connection, |connection, page| {
            connection
                .del::<_, ()>(page)
                .map_err(|error| failed("clear", &error))
        })
    }
}
