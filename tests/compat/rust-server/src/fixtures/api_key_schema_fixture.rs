use crate::TestSchema;
use alibi::config::ApiKeyDatabaseConfig;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::api_key::RateLimitDefaults;
use alibi::plugins::{ApiKeyPlugin, EmailPasswordPlugin, SessionManagementPlugin};
use alibi::seaorm::sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use alibi::store::SchemaMigrator;
use alibi::{AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{Json, Router, extract::Query, routing::get};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

const PROFILE_PATH: &str = "/__test/profiles/api-key-custom-schema/api/auth";
const STATE_PATH: &str = "/__test/api-key-custom-schema/state";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StateQuery {
    user_id: String,
}

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<Router> {
    let database = Database::connect(crate::sqlite_fixture::options())
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let mut config = base.clone().base_path(PROFILE_PATH);
    config.advanced.database.api_key = Some(ApiKeyDatabaseConfig {
        table_name: "fixture_api_credentials".into(),
        columns: [
            ("name", "fixture_label"),
            ("metadata", "fixture_metadata"),
            ("referenceId", "fixture_owner"),
            ("key", "fixture_digest"),
            ("lastRequest", "fixture_last_request"),
        ]
        .into_iter()
        .map(|(field, name)| (field.into(), name.into()))
        .collect(),
    });
    let store = crate::backend::store::<TestSchema>(config.clone(), database.clone());
    store.migrate().await?;
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config)
            .store(store)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SessionManagementPlugin::new())
            .plugin(
                ApiKeyPlugin::builder()
                    .enable_metadata(true)
                    .enable_session_for_api_keys(true)
                    .rate_limit(RateLimitDefaults {
                        enabled: false,
                        ..RateLimitDefaults::default()
                    })
                    .build(),
            )
            .build()
            .await?,
    );
    let routes = auth.clone().axum_router().with_state(auth);
    Ok(Router::new().nest(PROFILE_PATH, routes).route(
        STATE_PATH,
        get(move |Query(query): Query<StateQuery>| {
            let database = database.clone();
            async move {
                let tables = database
                    .query_all_raw(Statement::from_string(
                        DbBackend::Sqlite,
                        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('apikey', 'fixture_api_credentials') ORDER BY name",
                    ))
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.try_get::<String>("", "name").unwrap())
                    .collect::<Vec<_>>();
                let rows = database
                    .query_all_raw(Statement::from_sql_and_values(
                        DbBackend::Sqlite,
                        "SELECT id, fixture_label AS name, fixture_metadata AS metadata, fixture_last_request IS NOT NULL AS used FROM fixture_api_credentials WHERE fixture_owner = ? ORDER BY fixture_label",
                        [query.user_id.into()],
                    ))
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let metadata: Option<String> = row.try_get("", "metadata").unwrap();
                        json!({
                            "id": row.try_get::<String>("", "id").unwrap(),
                            "name": row.try_get::<String>("", "name").unwrap(),
                            "metadata": metadata.map(|value| serde_json::from_str::<Value>(&value).unwrap()),
                            "used": row.try_get::<bool>("", "used").unwrap()
                        })
                    })
                    .collect::<Vec<_>>();
                Json(json!({ "tables": tables, "rows": rows }))
            }
        }),
    ))
}
