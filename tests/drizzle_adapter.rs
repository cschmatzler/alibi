#![cfg(feature = "sqlx-sqlite")]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "drizzle_adapter/entities.rs"]
mod entities;

use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SessionManagementPlugin};
use alibi::store::{AuthStore, SchemaMigrator as _};
use alibi::{
    AuthAccount as _, AuthBuilder, AuthConfig, AuthRequest, AuthSchema, AuthSession as _,
    AuthUser as _, AuthVerification as _, CreateVerification, HttpMethod, UpdateAccount,
    UpdateUser,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt as _;

const SECRET: &str = "drizzle-sqlite-fixture-secret-at-least-32-characters";
const PASSWORD: &str = "drizzle-fixture-password";
const ORIGIN: &str = "http://localhost:3000";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Database(PathBuf);

impl Database {
    fn new() -> TestResult<Self> {
        let directory =
            std::env::temp_dir().join(format!("alibi-drizzle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        Ok(Self(directory))
    }

    fn file(&self) -> PathBuf {
        self.0.join("auth.sqlite")
    }

    fn url(&self) -> String {
        format!("sqlite://{}?mode=rwc", self.file().display())
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "requires the pinned reference server Node dependencies"]
async fn drizzle_sqlite_interoperates_with_sqlx() -> TestResult {
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = SqlxPool::connect(&text.url()).await?;
    let store = SqlxStore::<BundledSchema>::new(Arc::clone(&config), pool.clone());
    store.migrate().await?;
    interoperate(&text.file(), Arc::clone(&config), store, "text").await?;
    pool.close().await;

    let integer = Database::new()?;
    let pool = SqlxPool::connect(&integer.url()).await?;
    let store = SqlxStore::<entities::sqlx::Schema>::new(Arc::clone(&config), pool.clone());
    interoperate(&integer.file(), config, store, "integer").await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the pinned reference server Node dependencies"]
async fn drizzle_sqlite_interoperates_with_seaorm() -> TestResult {
    use alibi::seaorm::{
        SeaOrmStore, sea_orm, store::__private_test_support::bundled_schema::BundledSchema,
    };
    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = sea_orm::Database::connect(text.url()).await?;
    let store = SeaOrmStore::<BundledSchema>::new(Arc::clone(&config), pool.clone());
    store.migrate().await?;
    interoperate(&text.file(), Arc::clone(&config), store, "text").await?;
    pool.close().await?;

    let integer = Database::new()?;
    let pool = sea_orm::Database::connect(integer.url()).await?;
    let store = SeaOrmStore::<entities::seaorm::Schema>::new(Arc::clone(&config), pool.clone());
    interoperate(&integer.file(), config, store, "integer").await?;
    Ok(pool.close().await?)
}

async fn interoperate<S: AuthSchema>(
    database: &Path,
    config: Arc<AuthConfig>,
    store: impl AuthStore<S> + 'static,
    date_kind: &str,
) -> TestResult {
    let seed = reference(database, "seed", date_kind, Value::Null).await?;
    let id = seed["id"].as_str().unwrap();
    let auth = AuthBuilder::new((*config).clone())
        .store(store)
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(SessionManagementPlugin::new())
        .build()
        .await?;
    let session = auth
        .handle_request(request("get-session", None, seed["cookie"].as_str()))
        .await?;
    assert_eq!(session.status, 200);
    let session: Value = serde_json::from_slice(&session.body)?;
    assert_eq!(session["user"]["id"], id);
    assert_eq!(session["user"]["createdAt"], seed["createdAt"]);
    let expires_at = date(&session["session"]["expiresAt"])?;
    let store = auth.store();
    if date_kind == "integer" {
        let active = store
            .find_user_sessions(id, Some(expires_at - TimeDelta::milliseconds(1)), 10)
            .await?;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].expires_at(), expires_at);
        assert!(
            store
                .find_user_sessions(id, Some(expires_at), 10)
                .await?
                .is_empty()
        );
    }

    let updated = store
        .update_user(
            id,
            UpdateUser {
                name: Some("Renamed by Rust".into()),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(updated.name(), Some("Renamed by Rust"));
    let expiry = date(&seed["verificationExpiresAt"])?;
    let reference_verification = store
        .get_latest_verification_by_identifier("drizzle-proof")
        .await?
        .ok_or("Drizzle verification was not found")?;
    assert_eq!(reference_verification.expires_at(), expiry);
    _ = store
        .create_verification(CreateVerification {
            identifier: "rust-proof".into(),
            value: "rust-value".into(),
            expires_at: expiry,
        })
        .await?;
    let account = store
        .get_account("credential", &id.into())
        .await?
        .ok_or("credential account was not found")?;
    _ = store
        .update_account(
            &account.id(),
            UpdateAccount {
                access_token_expires_at: Some(expiry),
                ..Default::default()
            },
        )
        .await?;
    let sign_in = auth
        .handle_request(request(
            "sign-in/email",
            Some(json!({"email": "drizzle-owner@example.test", "password": PASSWORD})),
            None,
        ))
        .await?;
    assert_eq!(sign_in.status, 200);
    let cookie = sign_in
        .headers
        .get_all("set-cookie")
        .filter_map(|header| header.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let user = auth
        .handle_request(request(
            "sign-up/email",
            Some(json!({"name": "Rust owner", "email": "rust-owner@example.test", "password": PASSWORD})),
            None,
        ))
        .await?;
    assert_eq!(user.status, 200);
    let user: Value = serde_json::from_slice(&user.body)?;
    let observed = reference(
        database,
        "verify",
        date_kind,
        json!({"cookie": cookie, "accountId": account.id()}),
    )
    .await?;
    assert_eq!(
        observed,
        json!({
            "drizzleOwner": {"id": id, "name": "Renamed by Rust"},
            "rustOwner": {"id": &user["user"]["id"], "name": "Rust owner"},
            "sessions": 4,
            "dateKinds": [{"kind": date_kind}],
            "verificationExpiresAt": seed["verificationExpiresAt"],
            "accessTokenExpiresAt": seed["verificationExpiresAt"],
        })
    );
    Ok(())
}

fn date(value: &Value) -> TestResult<DateTime<Utc>> {
    Ok(
        DateTime::parse_from_rfc3339(value.as_str().ok_or("missing date string")?)?
            .with_timezone(&Utc),
    )
}

fn request(path: &str, body: Option<Value>, cookie: Option<&str>) -> AuthRequest {
    let method = if body.is_some() {
        HttpMethod::Post
    } else {
        HttpMethod::Get
    };
    let mut request = AuthRequest::new(method, format!("/api/auth/{path}"));
    _ = request.headers.insert("origin".into(), ORIGIN.into());
    _ = request
        .headers
        .insert("content-type".into(), "application/json".into());
    if let Some(cookie) = cookie {
        _ = request.headers.insert("cookie".into(), cookie.into());
    }
    request.body = body.map(|body| body.to_string().into_bytes());
    request
}

async fn reference(
    database: &Path,
    operation: &str,
    date_kind: &str,
    input: Value,
) -> TestResult<Value> {
    let probe = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/compat/reference-server/probes/drizzle-sqlite-interop.mjs");
    let mut child = tokio::process::Command::new("node")
        .arg(probe)
        .arg(database)
        .arg(operation)
        .arg(date_kind)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("missing fixture input")?;
    stdin.write_all(input.to_string().as_bytes()).await?;
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}
