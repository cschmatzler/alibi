//! A configured PostgreSQL namespace with an unchanged runtime search path.
use super::schema_validation_fixture::observation;
use crate::TestSchema;
use alibi::seaorm::sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement,
};
use alibi::{
    AuthBuilder, AuthConfig, AuthError, AuthRequest, AuthResponse, AuthResult, HttpMethod,
    integrations::axum::AxumIntegration,
    plugins::{EmailPasswordPlugin, SessionManagementPlugin, UserManagementPlugin},
    store::SchemaMigrator,
};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Clone, Default)]
pub(crate) struct Reset(Option<(DatabaseConnection, String)>);

impl Reset {
    pub(crate) async fn reset(&self) -> AuthResult<()> {
        if let Some((database, namespace)) = &self.0 {
            _ = database
                .execute_unprepared(&format!(
                    r#"DELETE FROM "{namespace}"."session";
                       DELETE FROM "{namespace}"."account";
                       DELETE FROM "{namespace}"."verification";
                       DELETE FROM "{namespace}"."user""#,
                ))
                .await
                .map_err(db_error)?;
        }
        Ok(())
    }
}

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<(Router, Reset)> {
    let Ok(connection_url) = std::env::var("BETTER_AUTH_TEST_POSTGRES_URL") else {
        return Ok((Router::new(), Reset::default()));
    };
    let database = Database::connect(&connection_url)
        .await
        .map_err(|error| alibi::AuthError::internal(error.to_string()))?;
    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| AuthError::internal("Missing PostgreSQL fixture port"))?;
    let namespace = format!("compat_schema_rust_{port}");
    let validation_namespace = format!("{namespace}_validation");
    let mut config = base
        .clone()
        .base_path("/__test/profiles/postgres-schema/api/auth");
    config.advanced.database.schema_name = Some(namespace.clone());
    let store = postgres_store(config.clone(), &database);
    store.migrate().await?;
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config)
            .store(store)
            .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SessionManagementPlugin::new())
            .plugin(UserManagementPlugin::new())
            .build()
            .await?,
    );
    let routes = auth.clone().axum_router().with_state(auth);
    let validation_config = base.clone();
    let reset = Reset(Some((database.clone(), namespace.clone())));
    let router = Router::new()
        .nest("/__test/profiles/postgres-schema/api/auth", routes)
        .route(
            "/__test/postgres-schema/state",
            get(move || schema_state(database, namespace)),
        )
        .route(
            "/api/auth/__test/postgres-schema-validation",
            get(move || validate_schema(connection_url, validation_config, validation_namespace)),
        );
    Ok((router, reset))
}

fn postgres_store(
    config: AuthConfig,
    database: &alibi::seaorm::DatabaseConnection,
) -> crate::backend::Store<TestSchema> {
    #[cfg(feature = "seaorm")]
    let connection = database.clone();
    #[cfg(not(feature = "seaorm"))]
    let connection = database.get_postgres_connection_pool().clone();
    crate::backend::Store::new(config, connection)
}

async fn validate_schema(
    connection_url: String,
    mut config: AuthConfig,
    namespace: String,
) -> AuthResult<Json<Value>> {
    let mut connection = ConnectOptions::new(connection_url);
    connection.max_connections(1);
    let database = Database::connect(connection).await.map_err(db_error)?;
    config.advanced.database.schema_name = Some(namespace.clone());
    let result = async {
        let store = Arc::new(postgres_store(config.clone(), &database));
        let auth = AuthBuilder::<TestSchema>::new(config.clone())
            .store_arc(store.clone())
            .build()
            .await?;
        let request = || AuthRequest::new(HttpMethod::Get, "/api/auth/ok");
        let before = observation(auth.handle_request(request()).await)?;
        store.migrate().await?;
        let migrated = observation(auth.handle_request(request()).await)?;
        database
            .execute_unprepared(&format!(r#"SET search_path TO "{namespace}""#))
            .await
            .map_err(db_error)?;
        database
            .execute_unprepared(r#"CREATE TEMP TABLE "user" (id text PRIMARY KEY)"#)
            .await
            .map_err(db_error)?;
        let mut unqualified = config.clone();
        unqualified.advanced.database.schema_name = None;
        let unqualified = AuthBuilder::<TestSchema>::new(unqualified.clone())
            .store(postgres_store(unqualified, &database))
            .build()
            .await?;
        let with_temporary_shadow = observation(unqualified.handle_request(request()).await)?;
        database
            .execute_unprepared(r#"DROP TABLE pg_temp."user""#)
            .await
            .map_err(db_error)?;
        database.execute_unprepared("RESET search_path").await.map_err(db_error)?;
        database
            .execute_unprepared(&format!(r#"
                ALTER TABLE "{namespace}"."user" DROP COLUMN image,
                    ADD COLUMN issuer text NOT NULL,
                    ADD COLUMN defaulted text NOT NULL DEFAULT '',
                    ADD COLUMN spare text,
                    ADD COLUMN generated bigint GENERATED ALWAYS AS IDENTITY
            "#))
            .await
            .map_err(db_error)?;
        let cached = observation(auth.handle_request(request()).await)?;
        config.advanced.database.validate_schema = Some(false);
        let fresh = AuthBuilder::<TestSchema>::new(config.clone())
            .store(postgres_store(config, &database))
            .build()
            .await?;
        let drift = observation(fresh.check_schema().await.map(|()| AuthResponse::new(200)))?;
        let bypass = observation(fresh.handle_request(request()).await)?;
        Ok(Json(json!({ "before": before, "migrated": migrated, "withTemporaryShadow": with_temporary_shadow, "cached": cached, "drift": drift, "bypass": bypass })))
    }.await;
    database
        .execute_unprepared(&format!(r#"DROP SCHEMA IF EXISTS "{namespace}" CASCADE"#))
        .await
        .map_err(db_error)?;
    result
}

async fn schema_state(
    database: alibi::seaorm::DatabaseConnection,
    namespace: String,
) -> AuthResult<Json<Value>> {
    let postgres = DbBackend::Postgres;
    let users = database
        .query_all_raw(Statement::from_string(
            postgres,
            format!(r#"SELECT id, "name", "email" FROM "{namespace}"."user" ORDER BY "email""#),
        ))
        .await
        .map_err(db_error)?;
    let users = users
        .iter()
        .map(|row| {
            Ok::<_, alibi::seaorm::sea_orm::DbErr>(json!({
                "id": row.try_get::<String>("", "id")?,
                "name": row.try_get::<String>("", "name")?,
                "email": row.try_get::<String>("", "email")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_error)?;
    let sessions = database
        .query_all_raw(Statement::from_string(
            postgres,
            format!(r#"SELECT "userId" AS owner FROM "{namespace}"."session""#),
        ))
        .await
        .map_err(db_error)?;
    let sessions = sessions
        .iter()
        .map(|row| {
            row.try_get::<String>("", "owner")
                .map(|owner| json!({"owner": owner}))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_error)?;
    let schema = database
        .query_one_raw(Statement::from_sql_and_values(
            postgres,
            "SELECT schema_name FROM information_schema.schemata WHERE schema_name = $1",
            [namespace.clone().into()],
        ))
        .await
        .map_err(db_error)?;
    let path = database
        .query_one_raw(Statement::from_string(postgres, "SHOW search_path"))
        .await
        .map_err(db_error)?
        .ok_or_else(|| AuthError::internal("Missing PostgreSQL search path"))?
        .try_get::<String>("", "search_path")
        .map_err(db_error)?;
    Ok(Json(json!({
        "schemaExists": schema.is_some(),
        "connectionUsesNamespace": path.contains(&namespace),
        "users": users,
        "sessions": sessions,
    })))
}

fn db_error(error: alibi::seaorm::sea_orm::DbErr) -> AuthError {
    AuthError::internal(error.to_string())
}
