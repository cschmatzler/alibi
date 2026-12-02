#![allow(
    dead_code,
    reason = "The standalone adapter tests each instantiate their own schema types"
)]

#[path = "auth_interop_entities.rs"]
pub(crate) mod entities;

use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SessionManagementPlugin};
use alibi::store::AuthStore;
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

pub(crate) const SECRET: &str = "sqlite-interop-fixture-secret-at-least-32-characters";
const PASSWORD: &str = "sqlite-interop-fixture-password";
pub(crate) const ORIGIN: &str = "http://localhost:3000";

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) struct Database(PathBuf);

impl Database {
    pub(crate) fn new() -> TestResult<Self> {
        let directory =
            std::env::temp_dir().join(format!("alibi-drizzle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        Ok(Self(directory))
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.0.join("auth.sqlite")
    }

    pub(crate) fn url(&self) -> String {
        format!("sqlite://{}?mode=rwc", self.file().display())
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "sqlx-postgres")]
pub(crate) struct PostgresDatabase {
    url: String,
    schema: String,
}

#[cfg(feature = "sqlx-postgres")]
impl PostgresDatabase {
    pub(crate) fn new() -> TestResult<Self> {
        let url = std::env::var("BETTER_AUTH_TEST_POSTGRES_URL")
            .map_err(|_| "BETTER_AUTH_TEST_POSTGRES_URL must name a disposable database")?;
        let schema = format!("interop_{}", uuid::Uuid::new_v4().simple());
        Ok(Self { url, schema })
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    pub(crate) fn config(&self) -> Arc<AuthConfig> {
        let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
        config.advanced.database.schema_name = Some(self.schema.clone());
        Arc::new(config)
    }

    pub(crate) fn target(&self) -> Target<'_> {
        Target::Postgres {
            url: &self.url,
            schema: &self.schema,
        }
    }

    pub(crate) async fn cleanup(&self) -> TestResult {
        let connection = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.url)
            .await?;
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema
        )))
        .execute(&connection)
        .await;
        connection.close().await;
        _ = result?;
        Ok(())
    }
}

#[cfg(feature = "seaorm-mysql")]
pub(crate) struct MysqlDatabase {
    admin: alibi::seaorm::sea_orm::DatabaseConnection,
    url: url::Url,
    name: String,
}

#[cfg(feature = "seaorm-mysql")]
impl MysqlDatabase {
    pub(crate) async fn new() -> TestResult<Self> {
        use alibi::seaorm::sea_orm::{ConnectionTrait as _, Database};

        let base = std::env::var("BETTER_AUTH_TEST_MYSQL_URL")
            .map_err(|_| "BETTER_AUTH_TEST_MYSQL_URL must name a disposable database")?;
        let name = format!("interop_{}", uuid::Uuid::new_v4().simple());
        let mut url = url::Url::parse(&base)?;
        url.set_path(&format!("/{name}"));
        let admin = Database::connect(&base).await?;
        _ = admin
            .execute_unprepared(&format!("CREATE DATABASE `{name}` CHARACTER SET utf8mb4"))
            .await?;
        Ok(Self { admin, url, name })
    }

    pub(crate) fn url(&self) -> &str {
        self.url.as_str()
    }

    pub(crate) fn target<'a>(&'a self, timestamp: &'a str) -> Target<'a> {
        Target::Mysql {
            url: self.url(),
            timestamp,
        }
    }

    pub(crate) async fn cleanup(self) -> TestResult {
        use alibi::seaorm::sea_orm::ConnectionTrait as _;

        let result = self
            .admin
            .execute_unprepared(&format!("DROP DATABASE `{}`", self.name))
            .await;
        let close = self.admin.close().await;
        _ = result?;
        Ok(close?)
    }
}

pub(crate) enum Target<'a> {
    #[cfg(feature = "seaorm-mysql")]
    Mysql {
        url: &'a str,
        timestamp: &'a str,
    },
    Sqlite {
        file: &'a Path,
        timestamp: &'a str,
    },
    #[cfg(feature = "sqlx-postgres")]
    Postgres {
        url: &'a str,
        schema: &'a str,
    },
}

impl Target<'_> {
    fn date_kind(&self) -> &str {
        match self {
            Self::Sqlite { timestamp, .. } => timestamp,
            #[cfg(feature = "seaorm-mysql")]
            Self::Mysql { timestamp, .. } => timestamp,
            #[cfg(feature = "sqlx-postgres")]
            Self::Postgres { .. } => "timestamp without time zone",
        }
    }
}

pub(crate) async fn interoperate<S: AuthSchema>(
    probe: &str,
    target: Target<'_>,
    config: Arc<AuthConfig>,
    store: impl AuthStore<S> + 'static,
) -> TestResult {
    let date_kind = target.date_kind();
    let seed = reference(probe, &target, "seed", Value::Null).await?;
    let id = seed["id"].as_str().unwrap();
    let auth = AuthBuilder::new((*config).clone())
        .store(store)
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(SessionManagementPlugin::new())
        .build()
        .await?;
    let store = auth.store();
    let session = auth
        .handle_request(request("get-session", None, seed["cookie"].as_str()))
        .await?;
    assert_eq!(
        session.status,
        200,
        "{}",
        String::from_utf8_lossy(&session.body)
    );
    let session: Value = serde_json::from_slice(&session.body)?;
    assert_eq!(session["user"]["id"], id);
    assert_eq!(session["user"]["createdAt"], seed["createdAt"]);
    let expires_at = date(&session["session"]["expiresAt"])?;
    if date_kind != "text" {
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
        .get_latest_verification_by_identifier("reference-proof")
        .await?
        .ok_or("Reference verification was not found")?;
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
            Some(json!({"email": "reference-owner@example.test", "password": PASSWORD})),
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
        probe,
        &target,
        "verify",
        json!({"cookie": cookie, "accountId": account.id()}),
    )
    .await?;
    assert_eq!(
        observed,
        json!({
            "referenceOwner": {"id": id, "name": "Renamed by Rust"},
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
    probe: &str,
    target: &Target<'_>,
    operation: &str,
    input: Value,
) -> TestResult<Value> {
    let probe = Path::new(env!("CARGO_MANIFEST_DIR")).join(probe);
    let mut command = tokio::process::Command::new("node");
    _ = command.arg(probe);
    match target {
        #[cfg(feature = "seaorm-mysql")]
        Target::Mysql { url, .. } => {
            _ = command
                .env("ALIBI_INTEROP_TEST_MYSQL_URL", url)
                .arg(operation);
        }
        Target::Sqlite { file, timestamp } => {
            _ = command.arg(file).arg(operation).arg(timestamp);
        }
        #[cfg(feature = "sqlx-postgres")]
        Target::Postgres { url, schema } => {
            _ = command
                .env("ALIBI_INTEROP_TEST_POSTGRES_URL", url)
                .arg(schema)
                .arg(operation);
        }
    }
    let mut child = command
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
