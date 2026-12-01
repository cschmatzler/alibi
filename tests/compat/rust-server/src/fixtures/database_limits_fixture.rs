use alibi::config::FindManyLimit;
use alibi::seaorm::Database;
use alibi::store::{AuthStore, SsoProvider, transaction};
use alibi::utils::json::JsValue;
use alibi::{
    AuthBuilder, AuthConfig, AuthError, AuthResult, AuthSchema, AuthUser, CreateAccount,
    CreateApiKey, CreateJwk, CreateMember, CreateOrganization, CreatePasskey, CreateSession,
    CreateUser, DatabaseError, ListUsersParams,
};
use axum::{Json, Router, extract::Query, routing::get};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Inputs {
    engine: String,
    mode: String,
}

pub(crate) fn router(config: &AuthConfig) -> Router {
    let config = config.clone();
    Router::new().route(
        "/api/auth/__test/database-limits",
        get(move |Query(inputs)| async move { run(config, inputs).await }),
    )
}

async fn run(mut config: AuthConfig, inputs: Inputs) -> AuthResult<Json<Value>> {
    let limits: BTreeMap<String, Option<String>> =
        serde_json::from_str(include_str!("../../../fixtures/database-limits.json"))
            .map_err(|error| AuthError::internal(error.to_string()))?;
    let raw = limits
        .get(&inputs.mode)
        .ok_or_else(|| AuthError::bad_request("Unknown database limit mode"))?;
    config.advanced.database.source_default_find_many_limit = raw
        .as_ref()
        .map(|value| value.parse::<f64>())
        .transpose()
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let limit = config.advanced.database.find_many_limit();
    let result = match inputs.engine.as_str() {
        "memory" => {
            let auth = AuthBuilder::in_memory(config).build().await?;
            sample(auth.store().as_ref(), limit).await?
        }
        "sqlite" => {
            let database = Database::connect(crate::sqlite_fixture::options())
                .await
                .map_err(|error| AuthError::internal(error.to_string()))?;
            crate::backend::migrate(&database)
                .await
                .map_err(|error| AuthError::internal(error.to_string()))?;
            let store = crate::backend::store::<crate::TestSchema>(config.clone(), database);
            let auth = AuthBuilder::new(config).store(store).build().await?;
            sample(auth.store().as_ref(), limit).await?
        }
        _ => return Err(AuthError::bad_request("Unknown database engine")),
    };
    Ok(Json(result))
}

async fn sample<S: AuthSchema>(
    store: &dyn AuthStore<S>,
    limit: FindManyLimit,
) -> AuthResult<Value> {
    let date = |month, day, year| {
        chrono::NaiveDate::from_ymd_opt(year, month, day)
            .and_then(|date| date.and_hms_opt(0, 0, 0))
            .map(|date| date.and_utc())
            .ok_or_else(|| AuthError::internal("Invalid fixture date"))
    };
    let expired = date(1, 1, 2000)?;
    let live = date(1, 1, 2100)?;
    let stored_key_id = transaction(store, move |tx| {
        Box::pin(async move {
            let mut last_id = None;
            for index in 0..3 {
                let key = tx
                    .create_jwk(CreateJwk {
                        id: None,
                        public_key: format!("public-{index}"),
                        private_key: format!("private-{index}"),
                        created_at: expired,
                        expires_at: None,
                        alg: None,
                        crv: None,
                    })
                    .await?;
                last_id = Some(key.id);
            }
            let last_id = last_id.ok_or_else(|| AuthError::internal("Missing fixture key"))?;
            if tx
                .get_jwk_by_id(&last_id)
                .await?
                .is_none_or(|key| key.id != last_id)
            {
                return Err(AuthError::internal(
                    "Fixture key read failed in its transaction",
                ));
            }
            Ok(last_id)
        })
    })
    .await?;
    let mut owners = Vec::new();
    for index in 0..103 {
        let email = format!("limit-{index:03}@fixture.test");
        let user = store
            .create_user(CreateUser::new().with_email(&email).with_name(&email))
            .await?;
        let Some(count) = [0, 1, 3].get(index) else {
            continue;
        };
        let user_id = user.id().into_owned();
        for row in 0..*count {
            _ = store
                .create_api_key(CreateApiKey {
                    reference_id: user_id.clone(),
                    config_id: "default".into(),
                    name: Some(format!("key-{row}")),
                    prefix: None,
                    key_hash: format!("hash-{index}-{row}"),
                    start: None,
                    expires_at: None,
                    remaining: None,
                    rate_limit_enabled: false,
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    refill_interval: None,
                    refill_amount: None,
                    permissions: None,
                    metadata: None,
                    enabled: true,
                })
                .await?;
            _ = store
                .create_passkey(CreatePasskey {
                    user_id: user_id.clone(),
                    name: JsValue::Undefined,
                    credential_id: format!("credential-{index}-{row}"),
                    public_key: "fixture-public-key".into(),
                    counter: 0,
                    device_type: "singleDevice".into(),
                    backed_up: false,
                    transports: JsValue::Undefined,
                    created_at: JsValue::Date(expired),
                    aaguid: JsValue::Undefined,
                })
                .await?;
            let provider_id = format!("provider-{index}-{row}");
            _ = store
                .create_sso_provider(SsoProvider {
                    id: provider_id.clone(),
                    issuer: "https://idp.fixture.test".into(),
                    domain: "fixture.test".into(),
                    provider_id,
                    user_id: Some(user_id.clone()),
                    organization_id: None,
                    oidc_config: None,
                    saml_config: None,
                    domain_verified: None,
                    additional_fields: Default::default(),
                })
                .await?;
            _ = store
                .create_account(CreateAccount {
                    additional_fields: Default::default(),
                    user_id: user_id.clone(),
                    account_id: format!("{index}-{row}").into(),
                    provider_id: "limit-fixture".into(),
                    access_token: None,
                    refresh_token: None,
                    id_token: None,
                    access_token_expires_at: None,
                    refresh_token_expires_at: None,
                    scope: None,
                    password: None,
                })
                .await?;
            _ = store
                .create_session(CreateSession {
                    additional_fields: Default::default(),
                    user_id: user_id.clone(),
                    token: Some(format!("session-{index}-{row}")),
                    expires_at: if row == 0 { expired } else { live },
                    ip_address: None,
                    user_agent: None,
                    impersonated_by: None,
                    active_organization_id: None,
                    active_team_id: None,
                })
                .await?;
        }
        owners.push(user_id);
    }

    let mut groups = Vec::new();
    let explicit = FindManyLimit::Integer(2);
    for (index, user_id) in owners.iter().enumerate() {
        let organization = store
            .create_organization(CreateOrganization::new(
                format!("Organization {index}"),
                format!("org-{index}"),
            ))
            .await?;
        for member in owners.iter().take([0, 1, 3][index]) {
            _ = store
                .create_member(CreateMember::new(&organization.id, member, "owner"))
                .await?;
        }
        groups.push(json!({
            "accounts": count(store.list_user_accounts_record_page(user_id, limit).await)?,
            "accountsExplicit": count(store.list_user_accounts_record_page(user_id, explicit).await)?,
            "providers": count(store.list_sso_providers_by_user(user_id).await)?,
            "providerCount": store.count_sso_providers_by_user(user_id).await?,
            "passkeys": count(store.list_passkeys_by_user(user_id).await)?,
            "members": count(store.find_organization_members(&organization.id, limit).await)?,
            "apiKeys": count(store.list_api_keys_page(user_id, None, false, limit).await.and_then(|rows| {
                rows.ok_or_else(|| AuthError::internal("Unsorted API key paging unavailable"))
            }))?,
            "sessions": count(store.list_user_sessions_record_page(user_id, false, limit).await)?,
            "sessionsActive": count(store.list_user_sessions_record_page(user_id, true, limit).await)?,
            "sessionsExplicit": count(store.list_user_sessions_record_page(user_id, false, explicit).await)?,
            "transaction": count(transaction_page(store, user_id, None, limit).await)?,
            "transactionActive": count(transaction_page(store, user_id, Some(Utc::now()), limit).await)?,
            "transactionExplicit": count(transaction_page(store, user_id, None, explicit).await)?,
        }));
    }
    let user_count = async |source_limit, source_offset| {
        let rows = store
            .list_users(ListUsersParams {
                source_limit,
                source_offset,
                sort_by: Some("email".into()),
                sort_direction: Some("asc".into()),
                ..Default::default()
            })
            .await;
        count(rows.map(|(users, _)| users))
    };
    Ok(json!({
        "groups": groups,
        "providers": count(store.list_sso_providers().await)?,
        "jwks": count(store.list_jwks().await)?,
        "jwksTransaction": count(transaction(store, |tx| Box::pin(tx.list_jwks())).await)?,
        "jwksCommitted": store.get_jwk_by_id(&stored_key_id).await?.is_some_and(|key| key.id == stored_key_id),
        "users": user_count(None, None).await?,
        "usersOffset": user_count(None, Some(2.0)).await?,
        "usersExplicit": user_count(Some(2.0), Some(1.0)).await?,
    }))
}

async fn transaction_page<S: AuthSchema>(
    store: &dyn AuthStore<S>,
    user_id: &str,
    expires_after: Option<DateTime<Utc>>,
    limit: FindManyLimit,
) -> AuthResult<Vec<S::Session>> {
    let user_id = user_id.to_owned();
    transaction(store, move |tx| {
        Box::pin(async move {
            tx.find_user_sessions_page(&user_id, expires_after, limit)
                .await
        })
    })
    .await
}

fn count<T>(rows: AuthResult<Vec<T>>) -> AuthResult<Value> {
    match rows {
        Ok(rows) => Ok(json!(rows.len())),
        Err(AuthError::Database(DatabaseError::Query(message)))
            if message.contains("datatype mismatch") =>
        {
            Ok(json!("SQLITE_MISMATCH"))
        }
        Err(error) => Err(error),
    }
}
