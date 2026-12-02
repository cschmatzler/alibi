use super::{Backend, Db, SeaOrm, Sqlx, TestResult};
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SessionManagementPlugin};
use alibi::store::UserStore as _;
use alibi::{AuthBuilder, AuthConfig, AuthRequest, AuthUser as _, HttpMethod, UpdateUser};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt as _;

const SECRET: &str = "drizzle-sqlite-fixture-secret-at-least-32-characters";
const PASSWORD: &str = "drizzle-fixture-password";
const ORIGIN: &str = "http://localhost:3000";

#[tokio::test]
#[ignore = "requires the pinned reference server Node dependencies"]
async fn drizzle_sqlite_text_dates_and_sessions_interoperate_with_both_native_stores() -> TestResult
{
    interoperate::<Sqlx>().await?;
    interoperate::<SeaOrm>().await
}

async fn interoperate<B: Backend>() -> TestResult {
    let db = Db::sqlite().await?;
    let database = db.directory.as_ref().unwrap().join("auth.sqlite");
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    let seed = reference(&database, "seed", Value::Null).await?;
    let id = seed["id"].as_str().unwrap();
    let config = AuthConfig::new(SECRET).base_url(ORIGIN);
    let auth = AuthBuilder::new(config.clone())
        .store(B::store(Arc::new(config), &connection))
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
    let observed = reference(&database, "verify", json!({"cookie": cookie})).await?;
    assert_eq!(
        observed,
        json!({
            "drizzleOwner": {"id": id, "name": "Renamed by Rust"},
            "rustOwner": {"id": &user["user"]["id"], "name": "Rust owner"},
            "sessions": 4,
            "dateKinds": [{"kind": "text"}],
        })
    );
    drop(auth);
    B::close(connection).await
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

async fn reference(database: &Path, operation: &str, input: Value) -> TestResult<Value> {
    let probe = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/compat/reference-server/probes/drizzle-sqlite-interop.mjs");
    let mut child = tokio::process::Command::new("node")
        .arg(probe)
        .arg(database)
        .arg(operation)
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
