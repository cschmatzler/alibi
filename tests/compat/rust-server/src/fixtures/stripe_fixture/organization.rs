use crate::{TestSchema, fixtures::startup_diagnostics_fixture::DiagnosticLog};
use alibi::endpoint::EndpointCall;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{
    EmailPasswordPlugin, OrganizationPlugin, StripeApi, StripeApiError,
    StripeOrganizationCustomerHooks, StripePlan, StripePlugin, StripeReferenceAuthorizer,
    StripeSubscriptionLookup, StripeSubscriptions,
};
use alibi::seaorm::Database;
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthError, AuthRequest, AuthResponse, AuthResult, AuthSchema,
    HttpMethod, Organization, SessionView, UserView,
};
use axum::Json;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{Layer as _, filter::filter_fn, layer::SubscriberExt};

pub(super) fn stripe_diagnostics(log: &DiagnosticLog) -> tracing::Dispatch {
    let events = filter_fn(|metadata| {
        metadata.is_event() && metadata.target().starts_with("alibi_plugins::stripe")
    });
    tracing::Dispatch::new(tracing_subscriber::registry().with(log.clone().with_filter(events)))
}

struct RemoteState {
    quantity: u32,
    missing_items: bool,
    deleted_customer: bool,
    remote_errors: bool,
    calls: Vec<String>,
    organization_id: Option<String>,
    customer_parameters: Option<Value>,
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
        let parameter = |key: &str| {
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
            (HttpMethod::Get, ["customers", "search"])
                if state.organization_id.as_ref().is_some_and(|id| {
                    parameter("query").is_some_and(|query| query.contains(id))
                        && parameter("limit") == Some("1")
                }) =>
            {
                let customers = state
                    .customer_parameters
                    .as_ref()
                    .map(|_| json!({"id":"cus_org_checkout"}))
                    .into_iter()
                    .collect::<Vec<_>>();
                ("customer:search".into(), json!({"data":customers}))
            }
            (HttpMethod::Post, ["customers"]) if state.organization_id.is_some() => {
                let organization_matches =
                    parameter("metadata[organizationId]") == state.organization_id.as_deref();
                state.customer_parameters = Some(json!({
                    "name": parameter("name"),
                    "description": parameter("description"),
                    "customerType": parameter("metadata[customerType]"),
                    "organizationMatches": organization_matches,
                    "fallback": parameter("metadata[fallback]"),
                    "preferred": parameter("metadata[preferred]"),
                    "callbackOnly": parameter("metadata[callbackOnly]"),
                    "onlyNullPresent": parameter("metadata[onlyNull]").is_some(),
                }));
                ("customer:create".into(), json!({"id":"cus_org_checkout"}))
            }
            (HttpMethod::Get, ["subscriptions"])
                if parameter("customer") == Some("cus_org_checkout") =>
            {
                ("subscription:checkout-list".into(), json!({"data":[]}))
            }
            (HttpMethod::Get, ["prices", "price_monthly"]) if state.organization_id.is_some() => (
                "price:read".into(),
                json!({"id":"price_monthly","recurring":{"interval":"month"}}),
            ),
            (HttpMethod::Post, ["checkout", "sessions"])
                if parameter("customer") == Some("cus_org_checkout") =>
            {
                let items: Vec<_> = (0..)
                    .map_while(|index| {
                        let price = parameter(&format!("line_items[{index}][price]"))?;
                        let quantity = parameter(&format!("line_items[{index}][quantity]"))
                            .and_then(|quantity| quantity.parse::<u32>().ok());
                        Some(json!({"price": price, "quantity": quantity}))
                    })
                    .collect();
                (
                    "checkout:create".into(),
                    json!({
                        "id":"cs_org_checkout","url":"https://billing.fixture.test/org-checkout",
                        "items": items,
                    }),
                )
            }
            (HttpMethod::Get, ["customers", "cus_org"]) if state.deleted_customer => (
                "customer:read".into(),
                json!({"id": "cus_org", "deleted": true}),
            ),
            (HttpMethod::Get, ["customers", "cus_org"]) => (
                "customer:read".into(),
                json!({"id": "cus_org", "name": "Original"}),
            ),
            (HttpMethod::Post, ["customers", "cus_org"])
                if parameter("name") == Some("Renamed") =>
            {
                if state.remote_errors {
                    state.calls.push("customer:rename".into());
                    return Err(StripeApiError {
                        code: None,
                        message: "Customer update unavailable".into(),
                    });
                }
                ("customer:rename".into(), json!({}))
            }
            (HttpMethod::Get, ["subscriptions", "sub_org"]) if state.missing_items => (
                "subscription:read".into(),
                json!({"id": "sub_org", "status": "active"}),
            ),
            (HttpMethod::Get, ["subscriptions", "sub_org"]) => (
                "subscription:read".into(),
                json!({
                    "id": "sub_org", "status": "active",
                    "items": {"data": [{
                        "id": "si_org_seats",
                        "price": {"id": "price_seat"},
                        "quantity": f64::from(state.quantity),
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
                let call = format!("subscription:seats:{quantity}");
                if state.remote_errors {
                    state.calls.push(call);
                    return Err(StripeApiError {
                        code: None,
                        message: "Seat update unavailable".into(),
                    });
                }
                state.quantity = quantity;
                (call, json!({}))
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

#[async_trait::async_trait]
impl StripeReferenceAuthorizer for OrganizationStripe {
    async fn authorize(
        &self,
        _: &UserView,
        _: &SessionView,
        reference_id: &str,
        action: &str,
        _: &EndpointCall,
    ) -> AuthResult<bool> {
        let state = self
            .0
            .lock()
            .map_err(|_| AuthError::internal("Fixture lock failed"))?;
        Ok(state.organization_id.as_deref() == Some(reference_id)
            && action == "upgrade-subscription")
    }
}

#[async_trait::async_trait]
impl StripeOrganizationCustomerHooks for OrganizationStripe {
    async fn create_parameters(
        &self,
        _: &Organization,
        _: &EndpointCall,
    ) -> AuthResult<Map<String, Value>> {
        self.0
            .lock()
            .map_err(|_| AuthError::internal("Fixture lock failed"))?
            .calls
            .push("customer:parameters".into());
        Ok(Map::from_iter([
            ("name".into(), json!("Callback name")),
            ("description".into(), json!("Callback description")),
            (
                "metadata".into(),
                json!({
                    "fallback":"callback-fallback","preferred":"callback-preferred","callbackOnly":"callback",
                }),
            ),
        ]))
    }

    async fn customer_created(
        &self,
        customer: &Value,
        organization: &Organization,
        _: &EndpointCall,
    ) -> AuthResult<()> {
        let id = field(customer, "id")?;
        if organization.name != "Original"
            || organization.additional_fields.get("stripeCustomerId") != Some(&json!(id))
        {
            return Err(AuthError::internal(
                "Invalid organization customer callback",
            ));
        }
        self.0
            .lock()
            .map_err(|_| AuthError::internal("Fixture lock failed"))?
            .calls
            .push("customer:callback".into());
        Err(AuthError::internal(
            "Fixture customer callback rejected the first link",
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Checkout,
    Organization,
    Subscription,
    ExistingQuantity,
    MissingItems,
    DeletedCustomer,
    RemoteErrors,
}

pub(super) async fn probe(config: AuthConfig, memory: bool, mode: Mode) -> AuthResult<Json<Value>> {
    if memory {
        return Box::pin(probe_store(AuthBuilder::in_memory(config), mode)).await;
    }
    let database = Database::connect(crate::sqlite_fixture::options())
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    crate::backend::migrate(&database)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let store = crate::backend::store::<TestSchema>(config.clone(), database);
    if mode == Mode::Organization {
        store.migrate_stripe_customer_columns(true).await?;
    } else {
        store.migrate_stripe(true).await?;
    }
    Box::pin(probe_store(
        AuthBuilder::<TestSchema>::new(config).store(store),
        mode,
    ))
    .await
}

async fn probe_store<S: AuthSchema>(
    builder: AuthBuilder<S>,
    mode: Mode,
) -> AuthResult<Json<Value>> {
    let remote = OrganizationStripe(Arc::new(Mutex::new(RemoteState {
        quantity: match mode {
            Mode::ExistingQuantity => 2,
            Mode::RemoteErrors => 99,
            _ => 1,
        },
        missing_items: mode == Mode::MissingItems,
        deleted_customer: mode == Mode::DeletedCustomer,
        remote_errors: mode == Mode::RemoteErrors,
        calls: Vec::new(),
        organization_id: None,
        customer_parameters: None,
    })));
    let mut stripe = StripePlugin::new("whsec_compat_fixture")
        .api(remote.clone())
        .organizations(true);
    if mode != Mode::Organization {
        stripe = stripe.subscriptions(
            StripeSubscriptions::using_auth_store(
                [
                    ("Standard", "price_seat"),
                    ("Seat Only", "price_monthly"),
                    ("Empty Seat Price", ""),
                ]
                .into_iter()
                .map(|(name, seat_price)| StripePlan {
                    name: name.into(),
                    price_id: Some("price_monthly".into()),
                    seat_price_id: Some(seat_price.into()),
                    proration_behavior: Some("always_invoice".into()),
                    ..Default::default()
                })
                .collect::<Vec<_>>(),
            )
            .authorize_reference(remote.clone())
            .organization_customer_hooks(remote.clone()),
        );
    }
    let auth = builder
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(OrganizationPlugin::new())
        .plugin(stripe)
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
    if mode == Mode::Checkout {
        return probe_checkout(&auth, &remote, organization_id, &cookie).await;
    }
    let database = &auth.context().database;
    let subscriptions = database
        .stripe_subscriptions()
        .ok_or_else(|| AuthError::internal("Missing fixture Stripe storage"))?;
    subscriptions
        .link_stripe_customer(organization_id, true, "cus_org")
        .await?;
    let subscription = if mode == Mode::Organization {
        None
    } else {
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
        Some(subscription)
    };
    let logger = DiagnosticLog::default();
    let subscriber = stripe_diagnostics(&logger);
    let (_, renamed) = post(
        &auth,
        "organization/update",
        json!({"organizationId": organization_id, "data": {"name": "Renamed"}}),
        &cookie,
        200,
    )
    .with_subscriber(subscriber)
    .await?;
    let seat_logs = DiagnosticLog::default();
    let seat_subscriber = stripe_diagnostics(&seat_logs);
    let added = Box::pin(auth.dispatch_endpoint(
        OrganizationPlugin::add_member_endpoint(&serde_json::from_value(json!({
            "userId": target_id, "organizationId": organization_id, "role": "member",
        }))?)?,
        alibi::endpoint::EndpointOptions::default(),
    ))
    .with_subscriber(seat_subscriber.clone())
    .await
    .map_err(|failure| failure.error)?
    .into_response()?;
    let member: Value = serde_json::from_slice(&added.body)?;
    let seats = || async {
        let Some(subscription) = &subscription else {
            return Ok(Value::Null);
        };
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
    .with_subscriber(seat_subscriber)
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
    let mut observation = json!({
        "name": renamed["name"],
        "nameSyncLogs": logger.entries(),
        "seatsAfterAdd": seats_after_add,
        "seatsAfterRemove": seats_after_remove,
        "blocked": blocked,
        "organizationStillExists": retained,
        "calls": state.calls,
    });
    if mode == Mode::RemoteErrors {
        observation["seatSyncLogs"] = json!(seat_logs.entries());
    }
    if mode == Mode::Organization {
        observation["subscriptionRoutesPresent"] = json!(
            auth.routes()
                .iter()
                .any(|(path, _)| path.starts_with("/subscription/"))
        );
    }
    Ok(Json(observation))
}

async fn probe_checkout<S: AuthSchema>(
    auth: &Alibi<S>,
    remote: &OrganizationStripe,
    organization_id: &str,
    cookie: &str,
) -> AuthResult<Json<Value>> {
    remote
        .0
        .lock()
        .map_err(|_| AuthError::internal("Fixture lock failed"))?
        .organization_id = Some(organization_id.to_owned());
    let store = auth
        .store()
        .stripe_subscriptions()
        .ok_or_else(|| AuthError::internal("Missing fixture Stripe storage"))?;
    let mut request = json!({
        "plan":"Standard","customerType":"organization","referenceId":organization_id,
        "disableRedirect":true,"successUrl":"/success","cancelUrl":"/cancel","seats":4,
        "metadata":{
            "fallback":null,"preferred":"checkout","onlyNull":null,
            "organizationId":"ignored-id","customerType":"ignored-type",
        },
    });
    let (_, failed) = post(auth, "subscription/upgrade", request.clone(), cookie, 400).await?;
    let link_after_failure = store.stripe_customer_id(organization_id, true).await?;
    let (_, checkout) = post(auth, "subscription/upgrade", request.clone(), cookie, 200).await?;
    request["plan"] = json!("Seat Only");
    let (_, seat_only) = post(auth, "subscription/upgrade", request.clone(), cookie, 200).await?;
    request["plan"] = json!("Empty Seat Price");
    let (_, without_seat) = post(auth, "subscription/upgrade", request, cookie, 200).await?;
    let linked = store.stripe_customer_id(organization_id, true).await?;
    let state = remote
        .0
        .lock()
        .map_err(|_| AuthError::internal("Fixture lock failed"))?;
    Ok(Json(json!({
        "failed": failed,
        "linkAfterFailure": link_after_failure,
        "checkout": checkout,
        "seatOnly": seat_only,
        "withoutSeat": without_seat,
        "linked": linked,
        "parameters": state.customer_parameters,
        "calls": state.calls,
    })))
}

pub(super) async fn signup<S: AuthSchema>(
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

pub(super) fn field<'a>(value: &'a Value, key: &str) -> AuthResult<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| AuthError::internal(format!("Fixture omitted {key}")))
}
