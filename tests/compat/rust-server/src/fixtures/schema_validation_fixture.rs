use crate::{TestSchema, backend};
use alibi::seaorm::sea_orm::{ConnectionTrait, Database};
use alibi::{
    Alibi, AuthConfig, AuthError, AuthRequest, AuthResponse, AuthResult, HttpMethod,
    endpoint::EndpointOptions,
    plugins::SessionManagementPlugin,
    store::{SchemaMigrator, SchemaMismatch},
};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;

pub(crate) fn router(config: AuthConfig) -> Router<Arc<Alibi<TestSchema>>> {
    Router::new().route(
        "/api/auth/__test/schema-validation",
        get(move || probe(config)),
    )
}

async fn probe(config: AuthConfig) -> AuthResult<Json<Value>> {
    let config = AuthConfig {
        base_url: config.base_url,
        secret: config.secret,
        ..AuthConfig::default()
    };
    let database = Database::connect("sqlite::memory:")
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let store = Arc::new(backend::store::<TestSchema>(
        config.clone(),
        database.clone(),
    ));
    let auth = Alibi::<TestSchema>::new(config.clone())
        .store_arc(store.clone())
        .build()
        .await?;
    let ok = || AuthRequest::new(HttpMethod::Get, "/api/auth/ok");
    let before_http = observation(auth.handle_request(ok()).await)?;
    let server = auth
        .dispatch_endpoint(
            SessionManagementPlugin::get_session_endpoint(),
            EndpointOptions::default(),
        )
        .await;
    let before_server = observation(
        server
            .map_err(|error| error.error)
            .and_then(|output| output.into_response()),
    )?;
    let sibling = Alibi::<TestSchema>::new(config.clone())
        .store(backend::store::<TestSchema>(
            config.clone(),
            database.clone(),
        ))
        .build()
        .await?;
    let before_sibling = observation(sibling.handle_request(ok()).await)?;
    let unrelated_database = Database::connect("sqlite::memory:")
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let unrelated = Alibi::<TestSchema>::new(config.clone())
        .store(backend::store::<TestSchema>(
            config.clone(),
            unrelated_database.clone(),
        ))
        .build()
        .await?;
    let unrelated_before = observation(unrelated.handle_request(ok()).await)?;
    unrelated_database
        .execute_unprepared(r#"CREATE TABLE "user" (id TEXT PRIMARY KEY)"#)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    store.migrate().await?;
    let migrated = observation(auth.handle_request(ok()).await)?;
    let migrated_sibling = observation(sibling.handle_request(ok()).await)?;
    let unrelated_after = observation(unrelated.handle_request(ok()).await)?;
    for ddl in [
        r#"ALTER TABLE "user" DROP COLUMN "image""#,
        r#"ALTER TABLE "user" ADD COLUMN "legacy" TEXT NOT NULL"#,
        r#"ALTER TABLE "user" ADD COLUMN "note" TEXT"#,
        r#"ALTER TABLE "user" ADD COLUMN "preset" TEXT NOT NULL DEFAULT 'retained'"#,
    ] {
        database
            .execute_unprepared(ddl)
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
    }
    let cached = observation(auth.handle_request(ok()).await)?;
    let fresh = Alibi::<TestSchema>::new(config.clone())
        .store(backend::store::<TestSchema>(
            config.clone(),
            database.clone(),
        ))
        .build()
        .await?;
    let drift = observation(fresh.handle_request(ok()).await)?;
    let jwt = jwt_schema_check(&config).await?;
    let mut disabled = config;
    disabled.advanced.database.validate_schema = Some(false);
    let unavailable = unavailable_schema_check(&disabled).await?;
    let without_check = Alibi::<TestSchema>::new(disabled.clone())
        .store(backend::store::<TestSchema>(disabled, database))
        .build()
        .await?;
    let bypass = observation(without_check.handle_request(ok()).await)?;
    let explicit = observation(
        without_check
            .check_schema()
            .await
            .map(|()| AuthResponse::new(200)),
    )?;
    Ok(Json(json!({
        "beforeHttp": before_http,
        "beforeServer": before_server,
        "beforeSibling": before_sibling,
        "unrelatedBefore": unrelated_before,
        "migrated": migrated,
        "migratedSibling": migrated_sibling,
        "unrelatedAfter": unrelated_after,
        "cached": cached,
        "drift": drift,
        "bypass": bypass,
        "explicit": explicit,
        "unavailable": unavailable,
        "jwt": jwt,
    })))
}

async fn jwt_schema_check(config: &AuthConfig) -> AuthResult<Value> {
    use alibi::plugins::jwt::JwtPlugin;
    let database = Database::connect("sqlite::memory:")
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let store = Arc::new(backend::store::<TestSchema>(
        config.clone(),
        database.clone(),
    ));
    store.migrate().await?;
    database
        .execute_unprepared(r#"ALTER TABLE "jwks" DROP COLUMN "alg""#)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let request = || AuthRequest::new(HttpMethod::Get, "/api/auth/ok");
    let configured = Alibi::<TestSchema>::new(config.clone())
        .store_arc(store.clone())
        .plugin(JwtPlugin::new())
        .build()
        .await?;
    let missing_column = observation(configured.handle_request(request()).await)?;
    let plain = Alibi::<TestSchema>::new(config.clone())
        .store_arc(store)
        .build()
        .await?;
    let without_plugin = observation(plain.handle_request(request()).await)?;
    database
        .execute_unprepared(r#"DROP TABLE "jwks""#)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let fresh = Alibi::<TestSchema>::new(config.clone())
        .store(backend::store::<TestSchema>(
            config.clone(),
            database.clone(),
        ))
        .plugin(JwtPlugin::new())
        .build()
        .await?;
    let missing_table = observation(fresh.handle_request(request()).await)?;
    database
        .execute_unprepared(r#"CREATE TABLE "jwks" (id TEXT PRIMARY KEY)"#)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let partial = Alibi::<TestSchema>::new(config.clone())
        .store(backend::store::<TestSchema>(config.clone(), database))
        .plugin(JwtPlugin::new())
        .build()
        .await?;
    let partial = observation(partial.handle_request(request()).await)?;
    Ok(json!({
        "missingColumn": missing_column,
        "withoutPlugin": without_plugin,
        "missingTable": missing_table,
        "partial": partial,
    }))
}

#[derive(Clone, Default)]
struct DiagnosticLog(Arc<Mutex<Vec<u8>>>);

impl Write for DiagnosticLog {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn unavailable_schema_check(config: &AuthConfig) -> AuthResult<Vec<Value>> {
    use alibi::{AuthBuilder, store::StatelessSchema};
    let mut results = Vec::new();
    for (mode, filter) in [
        (None, tracing::level_filters::LevelFilter::DEBUG),
        (Some(true), tracing::level_filters::LevelFilter::DEBUG),
        (Some(false), tracing::level_filters::LevelFilter::DEBUG),
        (Some(true), tracing::level_filters::LevelFilter::OFF),
    ] {
        let mut config = config.clone();
        config.advanced.database.validate_schema = mode;
        let log = DiagnosticLog::default();
        let output = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .with_max_level(filter)
            .with_writer(move || output.clone())
            .finish();
        let mut result = async move {
            let auth = AuthBuilder::<StatelessSchema>::in_memory(config)
                .build()
                .await?;
            let response = auth
                .handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/ok"))
                .await?;
            let explicit_check = match auth.check_schema().await {
                Err(AuthError::NotImplemented(_)) => false,
                Ok(()) => true,
                Err(error) => return Err(error),
            };
            Ok::<_, AuthError>(
                json!({ "explicitCheck": explicit_check, "status": response.status }),
            )
        }
        .with_subscriber(subscriber)
        .await?;
        let captured = log.0.lock().unwrap();
        let logs = String::from_utf8_lossy(&captured)
            .lines()
            .filter_map(|line| {
                let (level, message) = line.trim_start().split_once(' ')?;
                let message = message.trim_start();
                message
                    .starts_with("Schema validation is not available")
                    .then(|| json!({ "level": level.to_ascii_lowercase(), "message": message }))
            })
            .collect::<Vec<_>>();
        result["logs"] = json!(logs);
        results.push(result);
    }
    Ok(results)
}

pub(super) fn observation(result: AuthResult<AuthResponse>) -> AuthResult<Value> {
    match result {
        Ok(response) => Ok(json!({ "status": response.status })),
        Err(AuthError::SchemaMismatch(error)) => Ok(json!({
            "code": SchemaMismatch::CODE,
            "message": error.to_string(),
            "findings": error.findings,
        })),
        Err(error) => Err(error),
    }
}
