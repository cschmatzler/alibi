use super::{disposable_database, list_indexes};
use alibi::config::ApiKeyDatabaseConfig;
use alibi::middleware::RateLimitConfig;
use alibi::mongodb::driver::bson::{Bson, Document, doc};
use alibi::mongodb::driver::{Client, Database};
use alibi::mongodb::{MongoAdapter, MongoModel, MongoOptions, MongoSchema};
use alibi::plugins::api_key::{ApiKeyVerificationInput, CreateKeyRequest};
use alibi::plugins::{ApiKeyConfig, ApiKeyPlugin, EmailPasswordPlugin};
use alibi::{Alibi, AuthConfig, AuthRequest, HttpMethod};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Duration;

const BASE_URL: &str = "http://fixture.example.test";
const SECRET: &str = "local-mongodb-api-key-mapping-secret";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn mapping() -> ApiKeyDatabaseConfig {
    ApiKeyDatabaseConfig {
        table_name: "credential_records".into(),
        columns: [
            ("name", "credential label"),
            ("key", "credential_digest"),
            ("referenceId", "credential_owner"),
            ("metadata", "credential_metadata"),
            ("remaining", "uses_left"),
            ("lastRequest", "last_used_at"),
        ]
        .into_iter()
        .map(|(logical, physical)| (logical.into(), physical.into()))
        .collect(),
    }
}

#[test]
fn mapped_api_key_keeps_mongodb_document_identity_reserved() {
    let mut damaged = mapping();
    _ = damaged.columns.insert("key".into(), "_id".into());
    assert!(MongoModel::api_key_with_mapping(&damaged).is_err());
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL and the installed pinned reference-server dependencies"]
async fn mongodb_api_key_mapping_matches_the_published_plugin() -> Result<()> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let reference = disposable_database(&client);
    let result: Result<()> = async {
        let expected = tokio::process::Command::new("node")
            .arg("fixtures/mongodb-api-key-mapping.mjs")
            .arg(reference.name())
            .current_dir(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/compat/reference-server"
            ))
            .kill_on_drop(true)
            .output()
            .await?;
        if !expected.status.success() {
            return Err(format!(
                "Pinned MongoDB API-key fixture failed: {}",
                String::from_utf8_lossy(&expected.stderr)
            )
            .into());
        }
        let expected: Value = serde_json::from_slice(&expected.stdout)?;
        assert_eq!(
            expected,
            json!({
                "collections": ["credential_records"],
                "indexes": ["_id", "configId", "credential_digest", "credential_owner"],
                "createdName": "Mapped key",
                "admitted": true,
                "publicRemaining": 2,
                "listedNames": ["Renamed key", "Another key"],
                "storedName": "Renamed key",
                "ownerMatches": true,
                "digestStored": true,
                "metadata": { "scope": "native" },
                "storedRemainingMatches": true,
                "lastUsedStored": true,
                "deleted": true,
                "remaining": 0,
            })
        );
        assert_eq!(observe(&database).await?, expected);
        Ok(())
    }
    .await;
    let candidate_cleanup = database.drop().await;
    let reference_cleanup = reference.drop().await;
    result?;
    candidate_cleanup?;
    reference_cleanup?;
    Ok(())
}

async fn observe(database: &Database) -> Result<Value> {
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions::default(),
        MongoModel::auth_defaults()
            .into_iter()
            .chain([MongoModel::api_key_with_mapping(&mapping())?]),
    )?;
    let auth = Alibi::<MongoSchema>::new(
        AuthConfig::new(SECRET)
            .base_url(BASE_URL)
            .throw_api_errors(true),
    )
    .store(adapter)
    .rate_limit(RateLimitConfig::new().enabled(false))
    .plugin(EmailPasswordPlugin::new())
    .plugin(ApiKeyPlugin::with_config(ApiKeyConfig {
        enable_metadata: true,
        ..Default::default()
    }))
    .build()
    .await?;
    let call = async |path: &str, body: Option<Value>, params: &[(&str, &str)], cookie: &str| {
        let method = if body.is_some() {
            HttpMethod::Post
        } else {
            HttpMethod::Get
        };
        let mut request = AuthRequest::new(method, path);
        drop(request.headers.insert("origin".into(), BASE_URL.into()));
        drop(request.headers.insert("cookie".into(), cookie.into()));
        if let Some(body) = body {
            drop(
                request
                    .headers
                    .insert("content-type".into(), "application/json".into()),
            );
            request.body = Some(serde_json::to_vec(&body)?);
        }
        for &(name, value) in params {
            drop(request.query.insert(name.into(), value.into()));
        }
        let response = Box::pin(auth.handle_request(request)).await?;
        let body: Value = serde_json::from_slice(&response.body)
            .map_err(|error| format!("{path} returned HTTP {}: {error}", response.status))?;
        assert_eq!(response.status, 200, "{body}");
        let issued = response
            .headers
            .get_all("set-cookie")
            .filter(|header| header.starts_with("better-auth.session_token="))
            .last()
            .and_then(|header| header.split(';').next())
            .map(str::to_owned);
        Ok::<_, Box<dyn std::error::Error>>((body, issued))
    };
    let (signup, cookie) = call("/sign-up/email", Some(json!({
        "email": "worker@example.test", "name": "Mongo Owner", "password": "local-password-12345"
    })), &[], "").await?;
    let owner = signup["user"]["id"]
        .as_str()
        .ok_or("missing MongoDB user ID")?;
    let cookie = cookie.as_deref().ok_or("missing MongoDB session cookie")?;
    let created = Box::pin(auth.dispatch_endpoint(
        ApiKeyPlugin::create_endpoint(&CreateKeyRequest {
            user_id: Some(owner.into()),
            name: Some("Mapped key".into()),
            remaining: Some(3.0),
            metadata: Some(alibi::utils::json::parse_value(r#"{"scope":"native"}"#)?),
            ..Default::default()
        })?,
        Default::default(),
    ))
    .await?
    .decode()?;
    let id = &created.api_key.id;
    let (second, _) = call(
        "/api-key/create",
        Some(json!({"name":"Another key"})),
        &[],
        cookie,
    )
    .await?;
    let second = second["id"].as_str().ok_or("missing second API-key ID")?;
    let admitted = Box::pin(auth.dispatch_endpoint(
        ApiKeyPlugin::verify_endpoint(&ApiKeyVerificationInput {
            key: created.key.clone(),
            config_id: None,
            permissions: None,
        })?,
        Default::default(),
    ))
    .await?
    .into_response()?;
    assert_eq!(admitted.status, 200);
    let admitted: Value = serde_json::from_slice(&admitted.body)?;
    _ = call(
        "/api-key/update",
        Some(json!({"keyId":id,"name":"Renamed key"})),
        &[],
        cookie,
    )
    .await?;
    let (fetched, _) = call("/api-key/get", None, &[("id", id)], cookie).await?;
    let (listed, _) = call(
        "/api-key/list",
        None,
        &[("sortBy", "name"), ("sortDirection", "desc")],
        cookie,
    )
    .await?;
    let names = listed["apiKeys"]
        .as_array()
        .ok_or("missing API-key list")?
        .iter()
        .map(|record| record["name"].clone())
        .collect::<Vec<_>>();
    let collection = database.collection::<Document>("credential_records");
    let stored = collection
        .find_one(doc! {"credential label":"Renamed key"})
        .await?
        .ok_or("mapped row missing")?;
    let mut collections = database
        .list_collection_names()
        .filter(doc! {"name":{"$in":["apikey","credential_records"]}})
        .await?;
    collections.sort();
    let indexes = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let fields = list_indexes(&collection)
                .await?
                .into_iter()
                .flat_map(|index| index.keys.into_iter().map(|(name, _)| name))
                .collect::<BTreeSet<_>>();
            if fields.contains("credential_digest") && fields.contains("credential_owner") {
                return Ok::<_, alibi::mongodb::MongoError>(fields);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let (deleted, _) = call("/api-key/delete", Some(json!({"keyId":id})), &[], cookie).await?;
    _ = call(
        "/api-key/delete",
        Some(json!({"keyId":second})),
        &[],
        cookie,
    )
    .await?;
    Ok(json!({
        "collections": collections,
        "indexes": indexes,
        "createdName": created.api_key.name,
        "admitted": admitted["valid"] == true && admitted["key"]["referenceId"] == owner,
        "publicRemaining": fetched["remaining"],
        "listedNames": names,
        "storedName": stored.get_str("credential label")?,
        "ownerMatches": stored.get_str("credential_owner")? == owner,
        "digestStored": stored.get_str("credential_digest")? != created.key,
        "metadata": serde_json::from_str::<Value>(stored.get_str("credential_metadata")?)?,
        "storedRemainingMatches": stored.get_f64("uses_left")? == 2.0,
        "lastUsedStored": matches!(stored.get("last_used_at"), Some(Bson::DateTime(_))),
        "deleted": deleted["success"],
        "remaining": collection.count_documents(doc! {}).await?,
    }))
}
