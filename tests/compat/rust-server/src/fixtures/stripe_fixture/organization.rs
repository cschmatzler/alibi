use crate::TestSchema;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{
    EmailPasswordPlugin, OrganizationPlugin, StripeApi, StripeApiError, StripePlan, StripePlugin,
    StripeSubscriptionLookup, StripeSubscriptions,
};
use alibi::seaorm::Database;
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthError, AuthRequest, AuthResponse, AuthResult, AuthSchema,
    HttpMethod,
};
use axum::Json;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};

struct RemoteState {
    quantity: u32,
    calls: Vec<String>,
}

#[derive(Clone)]
struct OrganizationStripe(Arc<Mutex<RemoteState>>);

#[async_trait::async_trait]
impl StripeApi for OrganizationStripe {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, StripeApiError> {
        let parameter = |key| {
            parameters
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        let unexpected = || StripeApiError {
            code: None,
            message: format!("Unexpected organization Stripe request {method:?} {path:?}"),
        };
        let mut state = self.0.lock().map_err(|_| unexpected())?;
        let (call, result) = match (&method, path) {
            (HttpMethod::Get, ["customers", "cus_org"]) => (
                "customer:read".into(),
                json!({"id": "cus_org", "name": "Original"}),
            ),
            (HttpMethod::Post, ["customers", "cus_org"])
                if parameter("name") == Some("Renamed") =>
            {
                ("customer:rename".into(), json!({}))
            }
            (HttpMethod::Get, ["subscriptions", "sub_org"]) => (
                "subscription:read".into(),
                json!({
                    "id": "sub_org", "status": "active",
                    "items": {"data": [{
                        "id": "si_org_seats",
                        "price": {"id": "price_seat"},
                        "quantity": state.quantity,
                    }]}
                }),
            ),
            (HttpMethod::Post, ["subscriptions", "sub_org"])
                if parameter("items[0][id]") == Some("si_org_seats")
                    && parameter("items[1][id]").is_none()
                    && parameter("proration_behavior") == Some("always_invoice") =>
            {
                let quantity = parameter("items[0][quantity]")
                    .and_then(|quantity| quantity.parse().ok())
                    .ok_or_else(unexpected)?;
                state.quantity = quantity;
                (format!("subscription:seats:{quantity}"), json!({}))
            }
            (HttpMethod::Get, ["subscriptions"])
                if parameter("customer") == Some("cus_org")
                    && parameter("status") == Some("all")
                    && parameter("limit") == Some("100") =>
            {
                match parameter("starting_after") {
                    None => (
                        "subscription:list:first".into(),
                        json!({
                            "data": [{"id": "sub_canceled", "status": "canceled"}],
                            "has_more": true,
                        }),
                    ),
                    Some("sub_canceled") => (
                        "subscription:list:next".into(),
                        json!({
                            "data": [{"id": "sub_org", "status": "active"}],
                            "has_more": false,
                        }),
                    ),
                    _ => return Err(unexpected()),
                }
            }
            _ => return Err(unexpected()),
        };
        state.calls.push(call);
        Ok(result)
    }
}

pub(super) async fn probe(config: AuthConfig, memory: bool) -> AuthResult<Json<Value>> {
    if memory {
        return Box::pin(probe_store(AuthBuilder::in_memory(config))).await;
    }
    let database = Database::connect(crate::sqlite_fixture::options())
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    crate::backend::migrate(&database)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let store = crate::backend::store::<TestSchema>(config.clone(), database);
    store.migrate_stripe(true).await?;
    Box::pin(probe_store(
        AuthBuilder::<TestSchema>::new(config).store(store),
    ))
    .await
}

async fn probe_store<S: AuthSchema>(builder: AuthBuilder<S>) -> AuthResult<Json<Value>> {
    let remote = OrganizationStripe(Arc::new(Mutex::new(RemoteState {
        quantity: 1,
        calls: Vec::new(),
    })));
    let auth = builder
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(OrganizationPlugin::new())
        .plugin(
            StripePlugin::new("whsec_compat_fixture")
                .api(remote.clone())
                .subscriptions(
                    StripeSubscriptions::using_auth_store(vec![StripePlan {
                        name: "Standard".into(),
                        price_id: Some("price_monthly".into()),
                        seat_price_id: Some("price_seat".into()),
                        proration_behavior: Some("always_invoice".into()),
                        ..Default::default()
                    }])
                    .organizations(true),
                ),
        )
        .build()
        .await?;
    let owner = signup(&auth, "Owner", "owner@stripe-fixture.test").await?;
    let target = signup(&auth, "Target", "target@stripe-fixture.test").await?;
    let target_id = field(&target.1["user"], "id")?;
    let cookie = owner
        .0
        .headers
        .get_all("set-cookie")
        .filter_map(|header| header.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let (_, created) = post(
        &auth,
        "organization/create",
        json!({"name": "Original", "slug": "stripe"}),
        &cookie,
        200,
    )
    .await?;
    let organization_id = field(&created, "id")?;
    let database = &auth.context().database;
    let subscriptions = database
        .stripe_subscriptions()
        .ok_or_else(|| AuthError::internal("Missing fixture Stripe storage"))?;
    subscriptions
        .link_stripe_customer(organization_id, true, "cus_org")
        .await?;
    let subscription = subscriptions
        .create_subscription(None, organization_id, "standard", "cus_org", json!(1))
        .await?;
    subscriptions
        .update_subscription(
            &subscription.id,
            Map::from_iter([
                ("status".into(), json!("active")),
                ("stripeSubscriptionId".into(), json!("sub_org")),
            ]),
        )
        .await?;
    let (_, renamed) = post(
        &auth,
        "organization/update",
        json!({"organizationId": organization_id, "data": {"name": "Renamed"}}),
        &cookie,
        200,
    )
    .await?;
    let added = Box::pin(auth.dispatch_endpoint(
        OrganizationPlugin::add_member_endpoint(&serde_json::from_value(json!({
            "userId": target_id, "organizationId": organization_id, "role": "member",
        }))?)?,
        alibi::endpoint::EndpointOptions::default(),
    ))
    .await
    .map_err(|failure| failure.error)?
    .into_response()?;
    let member: Value = serde_json::from_slice(&added.body)?;
    let seats = || async {
        let row = subscriptions
            .find_subscription(StripeSubscriptionLookup::LocalId(&subscription.id))
            .await?
            .ok_or_else(|| AuthError::internal("Fixture subscription disappeared"))?;
        Ok::<_, AuthError>(row.fields.get("seats").cloned().unwrap_or(Value::Null))
    };
    let seats_after_add = seats().await?;
    _ = post(
        &auth,
        "organization/remove-member",
        json!({
            "organizationId": organization_id,
            "memberIdOrEmail": field(&member, "id")?,
        }),
        &cookie,
        200,
    )
    .await?;
    let seats_after_remove = seats().await?;
    let (_, blocked) = post(
        &auth,
        "organization/delete",
        json!({"organizationId": organization_id}),
        &cookie,
        400,
    )
    .await?;
    let retained = database
        .get_organization_by_id(organization_id)
        .await?
        .is_some();
    let state = remote
        .0
        .lock()
        .map_err(|_| AuthError::internal("Fixture lock failed"))?;
    Ok(Json(json!({
        "name": renamed["name"],
        "seatsAfterAdd": seats_after_add,
        "seatsAfterRemove": seats_after_remove,
        "blocked": blocked,
        "organizationStillExists": retained,
        "calls": state.calls,
    })))
}

async fn signup<S: AuthSchema>(
    auth: &Alibi<S>,
    name: &str,
    email: &str,
) -> AuthResult<(AuthResponse, Value)> {
    post(
        auth,
        "sign-up/email",
        json!({"name": name, "email": email, "password": "password123"}),
        "",
        200,
    )
    .await
}

async fn post<S: AuthSchema>(
    auth: &Alibi<S>,
    path: &str,
    body: Value,
    cookie: &str,
    expected: u16,
) -> AuthResult<(AuthResponse, Value)> {
    let mut request = AuthRequest::new(HttpMethod::Post, format!("/api/auth/{path}"));
    request.headers.extend([
        ("origin".into(), auth.context().config.base_url.clone()),
        ("content-type".into(), "application/json".into()),
        ("cookie".into(), cookie.to_owned()),
    ]);
    request.body = Some(serde_json::to_vec(&body)?);
    let response = Box::pin(auth.handle_request(request)).await?;
    if response.status != expected {
        return Err(AuthError::internal(format!(
            "{path}: {} {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        )));
    }
    let result = serde_json::from_slice(&response.body)?;
    Ok((response, result))
}

fn field<'a>(value: &'a Value, key: &str) -> AuthResult<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| AuthError::internal(format!("Fixture omitted {key}")))
}
