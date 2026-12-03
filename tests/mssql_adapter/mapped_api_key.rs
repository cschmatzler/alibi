use super::{execute, exercise_api_key_records, reference};
use alibi::config::{ApiKeyDatabaseConfig, DatabaseIdStrategy, FindManyLimit};
use alibi::middleware::RateLimitConfig;
use alibi::mssql::{MssqlDatabase, MssqlSchema, MssqlStore};
use alibi::plugins::api_key::{ApiKeyVerificationInput, CreateKeyRequest};
use alibi::plugins::{ApiKeyConfig, ApiKeyPlugin, EmailPasswordPlugin};
use alibi::store::ApiKeyStore;
use alibi::{Alibi, AuthConfig, AuthRequest, HttpMethod};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const BASE: &str = "http://fixture.example.test";
const SECRET: &str = "local-sql-server-parity-secret-for-verification";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) async fn exercise(database: &MssqlDatabase, serial: bool) -> Result<()> {
    let (table, mode) = if serial {
        ("mappedApiKeySerial]", "mapped-api-key-serial")
    } else {
        ("mappedApiKey]", "mapped-api-key")
    };
    let schema = database.default_schema().await?;
    let qualified = format!(
        "[{}].[{}]",
        schema.replace(']', "]]"),
        table.replace(']', "]]")
    );
    let candidate = Box::pin(observe(database, &schema, &qualified, table, serial)).await;
    let cleanup = execute(
        &mut database.connect().await?,
        &format!("DROP TABLE IF EXISTS {qualified}"),
    )
    .await;
    let candidate = candidate?;
    cleanup?;
    let expected = reference(mode).await?;
    assert_eq!(candidate, expected);
    assert_eq!(candidate["admitted"], true);
    assert_eq!(candidate["publicRemaining"], 2);
    assert_eq!(
        candidate["listedNames"],
        json!(["Renamed key", "Another key"])
    );
    assert_eq!(candidate["metadata"], json!({ "scope": "native" }));
    assert_eq!(candidate["remaining"], 0);
    Ok(())
}

async fn observe(
    database: &MssqlDatabase,
    schema: &str,
    qualified: &str,
    table: &str,
    serial: bool,
) -> Result<Value> {
    let mut config = AuthConfig::new(SECRET).base_url(BASE);
    config.advanced.database.generate_id = if serial {
        config.verification.database = Some(super::mapped_verification::mapping());
        Some(DatabaseIdStrategy::Serial)
    } else {
        Some(DatabaseIdStrategy::Uuid)
    };
    config.advanced.database.api_key = Some(ApiKeyDatabaseConfig {
        table_name: table.into(),
        columns: [
            ("name", "credential_label]"),
            ("key", "credential_digest"),
            ("configId", "credential_config"),
            ("referenceId", "credential_owner"),
            ("metadata", "credential metadata"),
            ("remaining", "uses_left"),
            ("lastRequest", "last_used_at"),
            ("rateLimitMax", "limit_max"),
            ("rateLimitTimeWindow", "limit_window"),
            ("rateLimitEnabled", "limit_enabled"),
            ("requestCount", "requests_used"),
            ("refillAmount", "refill_size"),
            ("refillInterval", "refill_interval"),
            ("lastRefillAt", "refilled_at"),
            ("expiresAt", "expires_at"),
            ("createdAt", "created_at"),
            ("updatedAt", "updated_at"),
        ]
        .into_iter()
        .map(|(field, column)| (field.into(), column.into()))
        .collect(),
    });
    let store = MssqlStore::new(config.clone(), database.clone());
    store.migrate_api_key().await?;
    let auth = Alibi::<MssqlSchema>::new(config.clone())
        .store(MssqlStore::new(config, database.clone()))
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new())
        .plugin(ApiKeyPlugin::with_config(ApiKeyConfig {
            enable_metadata: true,
            ..Default::default()
        }))
        .build()
        .await?;
    let call = async |path: &str, body: Option<Value>, query: &[(&str, &str)], cookie: &str| {
        let method = if body.is_some() {
            HttpMethod::Post
        } else {
            HttpMethod::Get
        };
        let mut request = AuthRequest::new(method, path);
        _ = request.headers.insert("origin".into(), BASE.into());
        _ = request.headers.insert("cookie".into(), cookie.into());
        if let Some(body) = body {
            _ = request
                .headers
                .insert("content-type".into(), "application/json".into());
            request.body = Some(serde_json::to_vec(&body)?);
        }
        for &(name, value) in query {
            _ = request.query.insert(name.into(), value.into());
        }
        let response = Box::pin(auth.handle_request(request)).await?;
        let body: Value = serde_json::from_slice(&response.body)?;
        assert_eq!(response.status, 200, "{path}: {body}");
        let cookie = response
            .headers
            .get_all("set-cookie")
            .find(|value| value.starts_with("better-auth.session_token="))
            .and_then(|value| value.split(';').next())
            .map(str::to_owned);
        Ok::<_, Box<dyn std::error::Error>>((body, cookie))
    };
    let (signup, cookie) = call(
        "/sign-up/email",
        Some(json!({
            "email": format!("rust-mapped-mssql-{serial}@example.test"),
            "name": "Fixture owner",
            "password": "local-password-12345"
        })),
        &[],
        "",
    )
    .await?;
    let owner = signup["user"]["id"].as_str().ok_or("missing user ID")?;
    let cookie = cookie.as_deref().ok_or("missing session cookie")?;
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
    assert_eq!(serial, id.parse::<i32>().is_ok());
    store.migrate_api_key().await?;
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
    let page = store
        .list_api_keys_page(owner, Some("name"), true, FindManyLimit::Integer(1))
        .await?
        .ok_or("missing sorted storage page")?;
    assert_eq!(
        page.iter()
            .map(|key| key.name.as_deref())
            .collect::<Vec<_>>(),
        [Some("Renamed key")]
    );
    const METADATA: &str = r#"{"scope":"native"}"#;
    store
        .repair_api_key_metadata(id, METADATA, r#"{ "scope": "native" }"#)
        .await?;
    store
        .repair_api_key_metadata(id, METADATA, r#"{"scope":"stale"}"#)
        .await?;
    let stored = database
        .connect()
        .await?
        .query(format!("SELECT * FROM {qualified} WHERE [id] = @P1"), &[id])
        .await?
        .into_row()
        .await?
        .ok_or("missing mapped row")?;
    let metadata = stored
        .try_get::<&str, _>("credential metadata")?
        .ok_or("missing metadata")?;
    assert_eq!(metadata, r#"{ "scope": "native" }"#);
    let table_metadata = database
        .tables(false)
        .await?
        .into_iter()
        .find(|entry| entry.name == table && entry.schema.as_deref() == Some(schema))
        .ok_or("missing mapped table")?;
    let mut columns = table_metadata
        .columns
        .into_iter()
        .map(|column| {
            (
                column.name,
                column.data_type,
                column.is_nullable,
                column.is_auto_incrementing,
            )
        })
        .collect::<Vec<_>>();
    columns.sort();
    let indexes = database
        .indexes(schema)
        .await?
        .into_iter()
        .filter(|index| index.table == table && !index.unique)
        .map(|index| {
            assert!(index.valid && !index.partial);
            assert_eq!(index.columns.len(), 1);
            (index.name, index.columns[0].name.clone())
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(indexes.len(), 3);
    let (deleted, _) = call("/api-key/delete", Some(json!({"keyId":id})), &[], cookie).await?;
    _ = call(
        "/api-key/delete",
        Some(json!({"keyId":second})),
        &[],
        cookie,
    )
    .await?;
    let remaining = store.list_api_keys_by_reference(owner).await?.len();
    _ = exercise_api_key_records(&store, owner).await?;
    Ok(json!({
        "columns": columns,
        "indexes": indexes,
        "createdName": created.api_key.name,
        "admitted": admitted["valid"] == true && admitted["key"]["referenceId"] == owner,
        "publicFields": fetched.as_object().ok_or("missing API-key object")?
            .keys().collect::<std::collections::BTreeSet<_>>(),
        "publicRemaining": fetched["remaining"],
        "listedNames": listed["apiKeys"].as_array().ok_or("missing API-key list")?
            .iter().map(|key| &key["name"]).collect::<Vec<_>>(),
        "storedName": stored.try_get::<&str, _>("credential_label]")?,
        "ownerMatches": stored.try_get::<&str, _>("credential_owner")? == Some(owner),
        "digestStored": stored.try_get::<&str, _>("credential_digest")?.is_some_and(|digest| digest != created.key),
        "metadata": serde_json::from_str::<Value>(metadata)?,
        "storedRemainingMatches": stored.try_get::<i32, _>("uses_left")? == Some(2),
        "lastUsedStored": stored.try_get::<chrono::NaiveDateTime, _>("last_used_at")?.is_some(),
        "deleted": deleted["success"],
        "remaining": remaining,
    }))
}
