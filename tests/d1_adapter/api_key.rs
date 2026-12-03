use super::Binding;
use alibi::config::ApiKeyDatabaseConfig;
use alibi::d1::{D1Binding, D1Statement};
use alibi::middleware::RateLimitConfig;
use alibi::plugins::api_key::ApiKeyVerificationInput;
use alibi::plugins::{ApiKeyConfig, ApiKeyPlugin, EmailPasswordPlugin};
use alibi::sqlx::{
    SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
};
use alibi::store::SchemaMigrator;
use alibi::{Alibi, AuthConfig, AuthRequest, HttpMethod};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

const BASE_URL: &str = "http://fixture.example.test";
const SECRET: &str = "local-d1-parity-signing-secret-for-both-runtimes";

#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_matches_mapped_api_key_storage() -> Result<(), Box<dyn std::error::Error>> {
    let binding = Arc::new(Binding::start()?);
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let mut config = AuthConfig::new(SECRET).base_url(BASE_URL);
        config.advanced.database.api_key = Some(ApiKeyDatabaseConfig {
            table_name: "credential_records".into(),
            columns: [
                ("name", "credential label"),
                ("key", "credential_digest"),
                ("referenceId", "credential_owner"),
                ("metadata", "credential_metadata"),
            ]
            .into_iter()
            .map(|(logical, physical)| (logical.into(), physical.into()))
            .collect(),
        });
        let store = SqlxStore::<BundledSchema>::new(config.clone(), pool.clone());
        store.migrate().await?;
        store.migrate().await?;
        let auth = Alibi::<BundledSchema>::new(config)
            .store(store)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new())
            .plugin(ApiKeyPlugin::with_config(ApiKeyConfig {
                enable_metadata: true,
                ..ApiKeyConfig::default()
            }))
            .build().await?;
        let call = async |path: &str, body: Option<Value>, cookie: Option<&str>| {
            let path = format!("/api/auth{path}");
            let method = if body.is_some() { HttpMethod::Post } else { HttpMethod::Get };
            let mut headers = HashMap::from([("origin".into(), BASE_URL.into())]);
            if body.is_some() {
                _ = headers.insert("content-type".into(), "application/json".into());
            }
            if let Some(cookie) = cookie {
                _ = headers.insert("cookie".into(), cookie.into());
            }
            let url = url::Url::parse(&format!("{BASE_URL}{path}"))?;
            let response = auth.handle_request(
                AuthRequest::from_parts(method, path, headers, body.map(|body| body.to_string().into_bytes()), HashMap::new()).with_url(url)
            ).await?;
            let data: Value = serde_json::from_slice(&response.body)?;
            assert_eq!(response.status, 200, "{data}");
            let session_cookie = response.headers.get_all("set-cookie")
                .find(|header| header.starts_with("better-auth.session_token="))
                .and_then(|header| header.split(';').next()).map(str::to_owned);
            Ok::<_, Box<dyn std::error::Error>>((data, session_cookie))
        };
        let (signup, cookie) = call("/sign-up/email", Some(json!({
            "email": "worker@example.test", "name": "D1 User", "password": "local-password-12345"
        })), None).await?;
        let cookie = Some(cookie.as_deref().ok_or("missing session cookie")?);
        let (created, _) = call("/api-key/create", Some(json!({
            "name": "Mapped key", "metadata": { "scope": "native" },
        })), cookie).await?;
        let id = created["id"].as_str().ok_or("missing API key ID")?;
        let key = created["key"].as_str().ok_or("missing API key")?;
        let verification = auth.dispatch_endpoint(
            ApiKeyPlugin::verify_endpoint(&ApiKeyVerificationInput {
                key: key.into(), config_id: None, permissions: None,
            })?,
            Default::default(),
        ).await?.into_response()?;
        assert_eq!(verification.status, 200);
        let admitted: Value = serde_json::from_slice(&verification.body)?;
        _ = call("/api-key/update", Some(json!({ "keyId": id, "name": "Renamed key" })), cookie).await?;
        let (list, _) = call("/api-key/list", None, cookie).await?;
        let names = list["apiKeys"].as_array().ok_or("missing API key list")?
            .iter().map(|row| row["name"].clone()).collect::<Vec<_>>();
        let state = binding.query(D1Statement::new(
            r#"SELECT "credential label" AS name, credential_digest AS digest, credential_owner AS owner, credential_metadata AS metadata FROM credential_records WHERE id = ?"#,
        ).bind([json!(id)])).await?;
        let stored = state.results.first().ok_or("missing mapped API key row")?;
        let metadata: Value = serde_json::from_str(stored["metadata"].as_str().ok_or("missing stored metadata")?)?;
        let tables = binding.query(D1Statement::new(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('apikey', 'credential_records') ORDER BY name",
        )).await?;
        let tables = tables.results.iter().map(|row| row["name"].clone()).collect::<Vec<_>>();
        let (deleted, _) = call("/api-key/delete", Some(json!({ "keyId": id })), cookie).await?;
        let counts = binding.query(D1Statement::new("SELECT COUNT(*) AS count FROM credential_records")).await?;
        let remaining = counts.results.first().ok_or("missing API key count")?;
        let actual = json!({
            "tables": tables,
            "createdName": created["name"],
            "admitted": admitted["valid"] == true && admitted["key"]["referenceId"] == signup["user"]["id"],
            "listedNames": names,
            "storedName": stored["name"],
            "ownerMatches": stored["owner"] == signup["user"]["id"],
            "digestStored": stored["digest"].as_str().is_some_and(|digest| digest != key),
            "metadata": metadata,
            "deleted": deleted["success"],
            "remaining": remaining["count"],
        });
        let expected: Value = binding.request(json!({ "operation": "mapped-api-key-reference" })).await?;
        assert_eq!(expected, json!({
            "tables": ["credential_records"],
            "createdName": "Mapped key",
            "admitted": true,
            "listedNames": ["Renamed key"],
            "storedName": "Renamed key",
            "ownerMatches": true,
            "digestStored": true,
            "metadata": { "scope": "native" },
            "deleted": true,
            "remaining": 0,
        }));
        assert_eq!(actual, expected);
        pool.close().await;
        Ok(())
    }.await;
    let binding = Arc::try_unwrap(binding).map_err(|_| "D1 store still holds the fixture")?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}
