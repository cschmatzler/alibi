use super::startup_diagnostics_fixture::DiagnosticLog;
use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{
    EmailPasswordPlugin, StripeApi, StripeApiError, StripeCheckoutOptions,
    StripeCheckoutParameters, StripeCustomerReference, StripeEventHandler, StripePlan,
    StripePlugin, StripeRequestOptions, StripeSubscription, StripeSubscriptionEvent,
    StripeSubscriptionEventHandler, StripeSubscriptionEventKind, StripeSubscriptionLookup,
    StripeSubscriptionStore, StripeSubscriptions,
};
use alibi::seaorm::DatabaseConnection;
use alibi::store::{AdapterAfterHook, AdapterEvent, StatelessSchema};
use alibi::utils::json::JsValue;
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthContext, AuthError, AuthPlugin, AuthResult, AuthSession,
    AuthUser, HttpMethod, ListUsersParams,
};
use axum::{Json, Router, extract::Query, http::StatusCode};
use serde_json::{Map, Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

mod organization;
mod startup;
mod user_customers;

struct EventHandler;

#[derive(Clone, Default)]
struct FixtureSubscriptions(Arc<Mutex<Vec<StripeSubscription>>>);

#[async_trait::async_trait]
impl AuthPlugin<StatelessSchema> for FixtureSubscriptions {
    fn name(&self) -> &'static str {
        "stripe-fixture-data"
    }

    fn routes(&self) -> Vec<alibi::AuthRoute> {
        Vec::new()
    }

    async fn on_init(
        &self,
        context: &mut alibi::AuthInitContext<StatelessSchema>,
    ) -> AuthResult<()> {
        context.register_adapter_after_hook(Arc::new(self.clone()));
        Ok(())
    }

    async fn on_request(
        &self,
        _request: &alibi::AuthRequest,
        _ctx: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<alibi::AuthResponse>> {
        Ok(None)
    }
}

#[async_trait::async_trait]
impl AdapterAfterHook<StatelessSchema> for FixtureSubscriptions {
    async fn after_write(
        &self,
        event: &AdapterEvent<StatelessSchema>,
        _store: &dyn alibi::AuthStore<StatelessSchema>,
    ) -> AuthResult<()> {
        let AdapterEvent::UserCreated(record) = event else {
            return Ok(());
        };
        let user = record.stored();
        let owner = user.id();
        let mut rows = self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?;
        let fixtures: &[(&str, &str, &str, &str)] = match user.name() {
            Some("Stripe Subscriber") => &[
                ("annual", "sTANDArd", "active", "year"),
                ("old", "Standard", "canceled", "month"),
                ("trial", "Standard", "trialing", "month"),
                ("unknown", "Unlisted", "active", "year"),
            ],
            Some("Stripe Lifecycle") => &[
                ("lifecycle", "Standard", "active", "month"),
                ("pending", "Standard", "incomplete", "month"),
            ],
            Some("Stripe Upgrade Active") => &[("upgrade-active", "standard", "active", "month")],
            Some("Stripe Trial History") => &[("previous-trial", "standard", "canceled", "month")],
            Some("Stripe Webhook Lifecycle") => {
                &[("webhook-pending", "standard", "incomplete", "month")]
            }
            Some("Stripe Webhook Diagnostics") => &[
                ("diagnostics-incomplete", "standard", "incomplete", "month"),
                ("diagnostics-canceled", "standard", "canceled", "month"),
            ],
            _ => &[],
        };
        for (id, plan, status, interval) in fixtures {
            let mut fields =
                std::collections::BTreeMap::from([("billingInterval".into(), json!(interval))]);
            if *id == "lifecycle" {
                fields.extend([
                    ("stripeCustomerId".into(), json!("cus_fixture")),
                    ("stripeSubscriptionId".into(), json!("sub_fixture")),
                    ("cancelAtPeriodEnd".into(), json!(true)),
                ]);
            }
            if *id == "upgrade-active" {
                fields.extend([
                    ("stripeCustomerId".into(), json!("cus_upgrade_active")),
                    ("stripeSubscriptionId".into(), json!("sub_upgrade_active")),
                    ("seats".into(), json!(1)),
                ]);
            }
            if *id == "previous-trial" {
                fields.insert("trialEnd".into(), json!("2026-01-01T00:00:00.000Z"));
            }
            if *id == "pending" {
                fields.insert("endedAt".into(), json!("2023-01-01T00:00:00.000Z"));
            }
            if *id == "webhook-pending" {
                fields.insert("stripeCustomerId".into(), json!("cus_webhook_fixture"));
            }
            if id.starts_with("diagnostics-") {
                fields.insert("stripeCustomerId".into(), json!("cus_diagnostics"));
            }
            rows.push(StripeSubscription {
                id: (*id).into(),
                plan: (*plan).into(),
                status: (*status).into(),
                reference_id: owner.to_string(),
                fields,
            });
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl StripeSubscriptionStore for FixtureSubscriptions {
    async fn stripe_customer_references(
        &self,
        customer_id: &str,
        _organizations: bool,
        limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        let rows = self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?;
        let mut owners = std::collections::BTreeSet::new();
        for row in rows
            .iter()
            .filter(|row| row.string("stripeCustomerId") == Some(customer_id))
        {
            let _ = owners.insert(row.reference_id.clone());
        }
        Ok(owners
            .into_iter()
            .take(limit)
            .map(|reference_id| StripeCustomerReference {
                reference_id,
                organization: false,
            })
            .collect())
    }

    async fn insert_subscription(
        &self,
        mut row: StripeSubscription,
    ) -> AuthResult<StripeSubscription> {
        if row.id.is_empty() {
            row.id = format!("dashboard-{}", row.reference_id);
        }
        self.0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .push(row.clone());
        Ok(row)
    }

    async fn list_active_subscriptions(
        &self,
        reference_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .iter()
            .filter(|record| {
                record.reference_id == reference_id
                    && matches!(record.status.as_str(), "active" | "trialing")
            })
            .take(limit)
            .cloned()
            .collect())
    }

    async fn list_stripe_customer_subscriptions(
        &self,
        customer_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .iter()
            .filter(|row| row.string("stripeCustomerId") == Some(customer_id))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .iter()
            .find(|record| match lookup {
                StripeSubscriptionLookup::LocalId(id) => record.id == id,
                StripeSubscriptionLookup::StripeId(id) => {
                    record
                        .fields
                        .get("stripeSubscriptionId")
                        .and_then(Value::as_str)
                        == Some(id)
                }
            })
            .cloned())
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        _ = self.update_subscription_returning(id, patch).await?;
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        mut patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let mut rows = self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?;
        Ok(rows
            .iter_mut()
            .find(|record| record.id == id)
            .map(|record| {
                if let Some(plan) = patch
                    .remove("plan")
                    .and_then(|value| value.as_str().map(str::to_owned))
                {
                    record.plan = plan;
                }
                if let Some(status) = patch
                    .remove("status")
                    .and_then(|value| value.as_str().map(str::to_owned))
                {
                    record.status = status;
                }
                record.fields.extend(patch);
                record.clone()
            }))
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        self.0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .retain(|record| record.id != id);
        Ok(())
    }

    async fn find_incomplete_subscription(
        &self,
        reference_id: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .iter()
            .find(|row| row.reference_id == reference_id && row.status == "incomplete")
            .cloned())
    }

    async fn create_subscription(
        &self,
        id: Option<&str>,
        reference_id: &str,
        plan: &str,
        customer: &str,
        seats: Value,
    ) -> AuthResult<StripeSubscription> {
        let row = StripeSubscription {
            id: id.map_or_else(|| format!("checkout-{reference_id}"), str::to_owned),
            reference_id: reference_id.into(),
            plan: plan.into(),
            status: "incomplete".into(),
            fields: [
                ("stripeCustomerId".into(), json!(customer)),
                ("seats".into(), seats),
            ]
            .into_iter()
            .collect(),
        };
        self.0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .push(row.clone());
        Ok(row)
    }

    async fn has_trialed(&self, reference_id: &str) -> AuthResult<bool> {
        Ok(self
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .iter()
            .any(|row| {
                row.reference_id == reference_id
                    && (row.status == "trialing"
                        || ["trialStart", "trialEnd"]
                            .iter()
                            .any(|key| row.fields.get(*key).is_some_and(|value| !value.is_null())))
            }))
    }
}

struct FixtureStripeApi;

#[derive(Clone, Default)]
struct SubscriptionEvents {
    calls: Arc<Mutex<Vec<String>>>,
    diagnostics: DiagnosticLog,
    plan_loads: Arc<AtomicUsize>,
}

struct FixturePlans {
    plans: Vec<StripePlan>,
    loads: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl alibi::plugins::StripePlanSource for FixturePlans {
    async fn plans(&self) -> AuthResult<Vec<StripePlan>> {
        _ = self.loads.fetch_add(1, Ordering::Relaxed);
        Ok(self.plans.clone())
    }
}

#[async_trait::async_trait]
impl StripeSubscriptionEventHandler for SubscriptionEvents {
    async fn on_subscription_event(&self, event: StripeSubscriptionEvent<'_>) -> AuthResult<()> {
        let id = event.stripe_subscription["id"].as_str();
        if !event
            .subscription
            .is_some_and(|row| row.string("stripeSubscriptionId") == id)
        {
            return Err(AuthError::internal(
                "subscription callback did not receive the saved row",
            ));
        }
        if event.kind == StripeSubscriptionEventKind::TrialExpired
            && !event
                .subscription
                .is_some_and(|row| row.status == "incomplete_expired")
        {
            return Err(AuthError::internal(
                "Trial expiry did not receive the updated status",
            ));
        }
        let mut calls = self
            .calls
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?;
        calls.push(format!("{:?}", event.kind));
        if event.kind == StripeSubscriptionEventKind::Updated
            && event.event.get("throwFromHook").and_then(JsValue::as_bool) == Some(true)
        {
            return Err(AuthError::internal("fixture subscription hook failed"));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl StripeEventHandler for SubscriptionEvents {
    async fn on_event(&self, event: &JsValue) -> AuthResult<()> {
        let calls = std::mem::take(
            &mut *self
                .calls
                .lock()
                .map_err(|_| AuthError::internal("fixture lock failed"))?,
        );
        let diagnostics = self.diagnostics.take_entries();
        let loads = self.plan_loads.load(Ordering::Relaxed);
        if let Some(expected) = event.get("expectedPlanLoads") {
            if expected.to_json_value()? != json!(loads) {
                return Err(AuthError::internal(format!(
                    "Unexpected Stripe plan source calls: {loads}"
                )));
            }
        }
        if let Some(expected) = event.get("expectedDiagnostics") {
            if expected.to_json_value()? != json!(diagnostics) {
                return Err(AuthError::internal(format!(
                    "Unexpected Stripe diagnostics {diagnostics:?}"
                )));
            }
        }
        if let Some(expected) = event.get("expectedHooks") {
            if expected.to_json_value()? != json!(calls) {
                return Err(AuthError::internal(format!(
                    "Unexpected subscription callbacks {calls:?}"
                )));
            }
        }
        Ok(())
    }
}

struct CheckoutParameters;

#[async_trait::async_trait]
impl StripeCheckoutParameters for CheckoutParameters {
    async fn parameters(
        &self,
        _user: &alibi::UserView,
        _session: &alibi::SessionView,
        _plan: &StripePlan,
        _subscription: &StripeSubscription,
        call: &alibi::endpoint::EndpointCall,
    ) -> AuthResult<StripeCheckoutOptions> {
        let metadata = call.body().and_then(|body| body.get("metadata"));
        let mut options = StripeCheckoutOptions {
            params: Map::from_iter([
                ("mode".into(), json!("payment")),
                ("locale".into(), json!("en")),
                (
                    "metadata".into(),
                    json!({"label": "checkout", "referenceId": "spoof"}),
                ),
                (
                    "subscription_data".into(),
                    json!({"metadata": {"label": "subscription", "subscriptionId": "spoof"}}),
                ),
            ]),
            ..Default::default()
        };
        if metadata
            .and_then(|metadata| metadata.get("matrix"))
            .and_then(JsValue::as_str)
            != Some("callback")
        {
            return Ok(options);
        }
        options.params.extend([
            ("customer".into(), json!("cus_callback")),
            (
                "customer_email".into(),
                json!("callback@stripe-fixture.test"),
            ),
            (
                "success_url".into(),
                json!("https://callback.stripe-fixture.test/success"),
            ),
            (
                "cancel_url".into(),
                json!("https://callback.stripe-fixture.test/cancel"),
            ),
            (
                "line_items".into(),
                json!([{"price": "price_callback", "quantity": 99}]),
            ),
            ("client_reference_id".into(), json!("callback_reference")),
            ("locale".into(), json!("de")),
            ("allow_promotion_codes".into(), json!(true)),
            ("billing_address_collection".into(), json!("required")),
            (
                "subscription_data".into(),
                json!({
                    "metadata": {"label": "subscription", "subscriptionId": "spoof"},
                    "trial_settings": {"end_behavior": {"missing_payment_method": "cancel"}}
                }),
            ),
        ]);
        if metadata
            .and_then(|metadata| metadata.get("variant"))
            .and_then(JsValue::as_str)
            == Some("override")
        {
            _ = options
                .params
                .insert("customer_update".into(), json!({"name": "never"}));
        }
        options.request_options = StripeRequestOptions {
            idempotency_key: Some("checkout-matrix".into()),
            stripe_account: Some("acct_checkout".into()),
            stripe_context: Some("acct_parent".into()),
            api_version: Some("2026-11-18.endive".into()),
            timeout: Some(std::time::Duration::from_millis(1250)),
        };
        Ok(options)
    }
}

#[async_trait::async_trait]
impl StripeApi for FixtureStripeApi {
    async fn request_with_options(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
        options: &StripeRequestOptions,
    ) -> Result<Value, StripeApiError> {
        let parameter = |name: &str| {
            parameters
                .iter()
                .find(|(field, _)| *field == name)
                .map(|(_, value)| *value)
        };
        if method != HttpMethod::Post
            || path != ["checkout", "sessions"]
            || parameter("metadata[matrix]") != Some("callback")
        {
            return self.request(method, path, parameters).await;
        }
        let customer_update = [
            ("name", parameter("customer_update[name]")),
            ("address", parameter("customer_update[address]")),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name.into(), json!(value))))
        .collect::<Map<_, _>>();
        let items: Vec<_> = (0..)
            .map_while(|index| {
                let price = parameter(&format!("line_items[{index}][price]"))?;
                let mut item = json!({ "price": price });
                if let Some(quantity) = parameter(&format!("line_items[{index}][quantity]"))
                    .and_then(|quantity| quantity.parse::<f64>().ok())
                {
                    item["quantity"] = json!(quantity);
                }
                Some(item)
            })
            .collect();
        Ok(json!({
            "id": "cs_checkout_options",
            "customer": parameter("customer"),
            "customerEmail": parameter("customer_email"),
            "customerUpdate": customer_update,
            "successUrl": parameter("success_url"),
            "cancelUrl": parameter("cancel_url"),
            "locale": parameter("locale"),
            "mode": parameter("mode"),
            "items": items,
            "clientReferenceMatches": parameter("client_reference_id").is_some_and(|id| Some(id) == parameter("metadata[referenceId]")),
            "subscriptionMetadataMatches": parameter("metadata[subscriptionId]").is_some_and(|id| Some(id) == parameter("subscription_data[metadata][subscriptionId]")),
            "label": parameter("metadata[label]"),
            "subscriptionLabel": parameter("subscription_data[metadata][label]"),
            "trial": parameter("subscription_data[trial_period_days]").and_then(|days| days.parse::<u32>().ok()),
            "trialSettings": {"end_behavior": {"missing_payment_method": parameter("subscription_data[trial_settings][end_behavior][missing_payment_method]")}},
            "promotionCodes": parameter("allow_promotion_codes").and_then(|value| value.parse::<bool>().ok()),
            "billingAddressCollection": parameter("billing_address_collection"),
            "idempotencyKey": options.idempotency_key,
            "stripeAccount": options.stripe_account,
            "stripeContext": options.stripe_context,
            "apiVersion": options.api_version,
            "timeout": options.timeout.map(|duration| duration.as_millis()),
        }))
    }

    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, StripeApiError> {
        let parameter = |name| {
            parameters
                .iter()
                .find(|(field, _)| *field == name)
                .map(|(_, value)| *value)
        };
        match (method, path) {
            (HttpMethod::Get, ["customers", "search"]) => Ok(json!({"data": []})),
            (HttpMethod::Post, ["customers"])
                if parameter("metadata[customerType]") == Some("user")
                    && parameter("metadata[userId]").is_some_and(|owner| owner != "spoof") =>
            {
                Ok(json!({ "id": "cus_upgrade_new" }))
            }
            (HttpMethod::Get, ["subscriptions"]) => {
                let data = if parameter("customer") == Some("cus_upgrade_active") {
                    vec![json!({
                        "id": "sub_upgrade_active", "status": "active", "schedule": "sched_previous",
                        "items": {"data": [
                            {"id": "si_base", "price": {"id": "price_monthly"}, "quantity": 1},
                            {"id": "si_shared", "price": {"id": "price_shared"}, "quantity": 2}
                        ]},
                    })]
                } else {
                    Vec::new()
                };
                Ok(json!({"data": data}))
            }
            (HttpMethod::Get, ["prices"])
                if parameter("active") == Some("true") && parameter("limit") == Some("1") =>
            {
                match parameter("lookup_keys[0]") {
                    Some("monthly-preferred") => Ok(json!({"data": [{
                        "id": "price_lookup_monthly", "recurring": {"usage_type": "metered"}
                    }]})),
                    Some("annual-preferred") => Ok(json!({"data": [{
                        "id": "price_lookup_annual", "recurring": {"usage_type": "licensed"}
                    }]})),
                    Some("empty") => Ok(json!({"data": []})),
                    Some("null-first") => {
                        Ok(json!({"data": [null, {"id": "price_should_not_be_used"}]}))
                    }
                    Some("missing-data") => Ok(json!({})),
                    _ => Err(StripeApiError {
                        message: "Price lookup unavailable".into(),
                        code: None,
                    }),
                }
            }
            (HttpMethod::Get, ["prices", price]) => Ok(json!({
                "id": price, "recurring": {"usage_type": if *price == "price_metered" { "metered" } else { "licensed" }},
            })),
            (HttpMethod::Post, ["checkout", "sessions"])
                if parameter("metadata[matrix]") == Some("pricing") =>
            {
                Ok(json!({
                    "id": "cs_pricing",
                    "price": parameter("line_items[0][price]"),
                    "quantity": parameter("line_items[0][quantity]").and_then(|value| value.parse::<f64>().ok()),
                    "trial": parameter("subscription_data[trial_period_days]").and_then(|value| value.parse::<u32>().ok()),
                    "successUrl": parameter("success_url"),
                    "cancelUrl": parameter("cancel_url"),
                    "locale": parameter("locale"),
                }))
            }
            (HttpMethod::Post, ["checkout", "sessions"])
                if parameter("mode") == Some("subscription")
                    && parameter("customer") == Some("cus_upgrade_new")
                    && parameter("customer_update[name]") == Some("auto")
                    && parameter("success_url").is_some_and(|url| url.contains("/subscription/success?callbackURL=%2Fconfirmation%3Fx%3D1&checkoutSessionId={CHECKOUT_SESSION_ID}"))
                    && parameter("cancel_url").is_some_and(|url| url.ends_with("/billing"))
                    && parameter("metadata[userId]") != Some("spoof")
                    && parameter("metadata[referenceId]") == parameter("client_reference_id")
                    && parameter("metadata[subscriptionId]").is_some_and(|id| id != "spoof")
                    && parameter("metadata[subscriptionId]") == parameter("subscription_data[metadata][subscriptionId]")
                    && parameter("metadata[label]") == Some("checkout")
                    && parameter("subscription_data[metadata][label]") == Some("subscription")
                    && parameter("locale") == Some("en") =>
            {
                Ok(json!({
                    "id": "cs_upgrade", "url": "https://billing.fixture.test/checkout",
                    "price": parameter("line_items[0][price]"),
                    "quantity": parameter("line_items[0][quantity]").map(|quantity| quantity.parse::<f64>().unwrap_or_default()),
                    "trial": parameter("subscription_data[trial_period_days]").map(|days| days.parse::<u32>().unwrap_or_default()),
                }))
            }
            (HttpMethod::Post, ["billing_portal", "sessions"])
                if parameter("customer") == Some("cus_upgrade_active")
                    && parameter("flow_data[subscription_update_confirm][subscription]") == Some("sub_upgrade_active")
                    && parameter("flow_data[subscription_update_confirm][items][0][id]") == Some("si_base")
                    && parameter("flow_data[subscription_update_confirm][items][0][price]") == Some("price_yearly")
                    && parameter("flow_data[after_completion][redirect][return_url]") == parameter("return_url") =>
            {
                Ok(json!({ "url": "https://billing.fixture.test/change" }))
            }
            (HttpMethod::Get, ["subscription_schedules"]) => Ok(json!({
                "data": [{"id": "sched_previous", "status": "active", "subscription": {"id": "sub_upgrade_active"},
                    "metadata": {"source": "@better-auth/stripe"}}]
            })),
            (HttpMethod::Post, ["subscription_schedules", "sched_previous", "release"]) => Ok(json!({})),
            (HttpMethod::Post, ["subscription_schedules"])
                if parameter("from_subscription") == Some("sub_upgrade_active") =>
            {
                Ok(json!({
                    "id": "sched_next", "phases": [{
                        "start_date": 1000, "end_date": 2000,
                        "items": [{"price": {"id": "price_monthly"}, "quantity": 1}, {"price": "price_shared", "quantity": 2}]
                    }]
                }))
            }
            (HttpMethod::Post, ["subscription_schedules", "sched_next"])
                if parameter("metadata[source]") == Some("@better-auth/stripe")
                    && parameter("phases[0][start_date]") == Some("1000")
                    && parameter("phases[1][start_date]") == Some("2000")
                    && parameter("phases[1][items][0][price]") == Some("price_metered")
                    && parameter("phases[1][items][0][quantity]").is_none()
                    && parameter("phases[1][items][1][price]") == Some("price_extra") =>
            {
                Ok(json!({}))
            }
            (HttpMethod::Post, ["subscriptions", "sub_upgrade_active"])
                if parameter("items[0][id]") == Some("si_base")
                    && parameter("items[0][price]") == Some("price_metered")
                    && parameter("items[0][quantity]").is_none()
                    && parameter("items[1][id]") == Some("si_shared")
                    && parameter("items[1][deleted]") == Some("true")
                    && parameter("items[2][price]") == Some("price_extra")
                    && parameter("proration_behavior") == Some("always_invoice") =>
            {
                Ok(json!({}))
            }
            (HttpMethod::Post, ["billing_portal", "sessions"])
                if parameter("customer") == Some("cus_fixture") =>
            {
                let flow = if parameter("flow_data[subscription_cancel][subscription]")
                    == Some("sub_fixture")
                {
                    "cancel"
                } else {
                    "portal"
                };
                Ok(json!({ "url": format!("https://billing.fixture.test/{flow}") }))
            }
            (HttpMethod::Get, ["subscriptions", "sub_fixture"]) => Ok(json!({
                "id": "sub_fixture", "status": "active", "cancel_at_period_end": true,
            })),
            (HttpMethod::Get, ["subscriptions", "sub_without_items"]) => {
                Ok(json!({"id": "sub_without_items", "items": {"data": []}}))
            }
            (HttpMethod::Get, ["subscriptions", "sub_webhook_trial"]) => Ok(json!({
                "id": "sub_webhook_trial", "status": "trialing", "cancel_at_period_end": false,
                "trial_start": 1735689600, "trial_end": 1738368000,
                "items": {"data": [{"price": {"id": "price_yearly", "recurring": {"interval": "year"}}, "current_period_start": 1735689600, "current_period_end": 1767225600, "quantity": 2}]},
            })),
            (HttpMethod::Post, ["subscriptions", "sub_fixture"])
                if parameter("cancel_at_period_end") == Some("false") =>
            {
                Ok(json!({
                    "id": "sub_fixture", "status": "active", "cancel_at_period_end": false,
                }))
            }
            (HttpMethod::Get, ["checkout", "sessions", id @ ("cs_fixture" | "cs_unpaid")]) => Ok(json!({
                "metadata": { "subscriptionId": "pending" },
                "subscription": { "id": "sub_checkout" },
                "payment_status": if *id == "cs_unpaid" { "unpaid" } else { "paid" },
            })),
            (HttpMethod::Get, ["subscriptions", "sub_checkout"]) => Ok(json!({
                "id": "sub_checkout", "status": "active", "cancel_at_period_end": false,
                "trial_start": 1735689600, "trial_end": 1738368000, "ended_at": 1704067200, "items": { "data": [
                    { "price": { "id": "price_yearly", "recurring": { "interval": "year" } }, "current_period_start": 0, "current_period_end": 1767225600, "quantity": 2.5 },
                ] },
            })),
            _ => Err(StripeApiError {
                code: Some("resource_missing".into()),
                message: "Unknown fixture request".into(),
            }),
        }
    }
}

#[async_trait::async_trait]
impl StripeEventHandler for EventHandler {
    async fn on_event(&self, event: &JsValue) -> AuthResult<()> {
        if event.get("type").and_then(JsValue::as_str) == Some("fixture.reject") {
            return Err(AuthError::internal("fixture rejected event"));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct StripeFixtureReset {
    auth: Arc<Alibi<StatelessSchema>>,
    subscriptions: FixtureSubscriptions,
    events: SubscriptionEvents,
}

impl StripeFixtureReset {
    pub(crate) async fn reset(&self) -> AuthResult<()> {
        let database = &self.auth.context().database;
        loop {
            let (users, _) = database.list_users(ListUsersParams::default()).await?;
            if users.is_empty() {
                break;
            }
            for user in users {
                database.delete_user(&user.id()).await?;
            }
        }
        self.subscriptions
            .0
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .clear();
        self.events
            .calls
            .lock()
            .map_err(|_| AuthError::internal("fixture lock failed"))?
            .clear();
        _ = self.events.diagnostics.take_entries();
        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct SignupStateQuery {
    email: String,
}

async fn signup_state(auth: &Alibi<StatelessSchema>, email: &str) -> AuthResult<Value> {
    let database = &auth.context().database;
    let Some(user) = database.get_user_by_email(&email.into()).await? else {
        return Ok(json!({ "user": null, "tokens": [] }));
    };
    let sessions = database.get_user_sessions(&user.id()).await?;
    let tokens = sessions.iter().map(AuthSession::token).collect::<Vec<_>>();
    Ok(json!({ "user": user, "tokens": tokens }))
}

pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<(Router, StripeFixtureReset)> {
    let organization_config = config.clone();
    let startup_config = config.clone();
    let user_config = config.clone();
    let mut router = Router::new()
        .route(
            "/api/auth/__test/stripe-organization",
            axum::routing::get(
                move |axum::extract::Query(query): axum::extract::Query<
                    std::collections::BTreeMap<String, String>,
                >| {
                    let memory = query
                        .get("storage")
                        .is_some_and(|storage| storage == "memory");
                    let mode = match query.get("scenario").map(String::as_str) {
                        Some("customer") => organization::Mode::Checkout,
                        Some("organization-only") => organization::Mode::Organization,
                        Some("existing-quantity") => organization::Mode::ExistingQuantity,
                        Some("missing-items") => organization::Mode::MissingItems,
                        Some("deleted-customer") => organization::Mode::DeletedCustomer,
                        Some("remote-errors") => organization::Mode::RemoteErrors,
                        _ => organization::Mode::Subscription,
                    };
                    organization::probe(organization_config.clone(), memory, mode)
                },
            ),
        )
        .route(
            "/api/auth/__test/stripe-user-customers",
            axum::routing::get(move || user_customers::probe(user_config.clone())),
        )
        .route(
            "/api/auth/__test/stripe-startup-pricing",
            axum::routing::get(move || startup::probe(startup_config.clone())),
        );
    for (name, secret) in [("stripe", "whsec_compat_fixture"), ("stripe-no-secret", "")] {
        let path = format!("/__test/profiles/{name}/api/auth");
        let config = config.clone().base_path(path.clone());
        let auth = Arc::new(
            AuthBuilder::<TestSchema>::new(config.clone())
                .store(crate::backend::store::<TestSchema>(
                    config,
                    database.clone(),
                ))
                .rate_limit(RateLimitConfig::new().enabled(false))
                .plugin(StripePlugin::new(secret).on_event(EventHandler))
                .build()
                .await?,
        );
        router = router.nest(&path, auth.clone().axum_router().with_state(auth));
    }
    let path = "/__test/profiles/stripe-subscriptions/api/auth";
    let store = FixtureSubscriptions::default();
    let events = SubscriptionEvents::default();
    let subscriptions = StripeSubscriptions::new(
        store.clone(),
        FixturePlans {
            loads: events.plan_loads.clone(),
            plans: vec![
                StripePlan {
                    name: "Standard".into(),
                    price_id: Some("price_monthly".into()),
                    annual_discount_price_id: Some("price_yearly".into()),
                    limits: Some(json!({ "seats": 3 })),
                    line_items: vec![json!({"price": "price_shared"})],
                    free_trial_days: Some(7),
                    ..Default::default()
                },
                StripePlan {
                    name: "Metered".into(),
                    price_id: Some("price_metered".into()),
                    line_items: vec![json!({"price": "price_extra"})],
                    proration_behavior: Some("always_invoice".into()),
                    ..Default::default()
                },
                StripePlan {
                    name: "Lookup Preferred".into(),
                    price_id: Some("price_monthly".into()),
                    annual_discount_price_id: Some("price_yearly".into()),
                    lookup_key: Some("monthly-preferred".into()),
                    annual_discount_lookup_key: Some("annual-preferred".into()),
                    ..Default::default()
                },
                StripePlan {
                    name: "Lookup Fallback".into(),
                    price_id: Some("price_metered".into()),
                    annual_discount_price_id: Some("price_metered".into()),
                    lookup_key: Some("empty".into()),
                    annual_discount_lookup_key: Some("null-first".into()),
                    ..Default::default()
                },
                StripePlan {
                    name: "Lookup Unavailable".into(),
                    price_id: Some("price_metered".into()),
                    annual_discount_price_id: Some("price_metered".into()),
                    lookup_key: Some("rejected".into()),
                    annual_discount_lookup_key: Some("missing-data".into()),
                    ..Default::default()
                },
            ],
        },
    )
    .checkout_parameters(CheckoutParameters)
    .subscription_events(events.clone());
    let config = config
        .clone()
        .base_url(format!("{}{path}/", config.base_url));
    let auth = Arc::new(
        AuthBuilder::in_memory(config)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(store.clone())
            .plugin(
                StripePlugin::new("whsec_compat_fixture")
                    .on_event(events.clone())
                    .subscriptions(subscriptions)
                    .api(FixtureStripeApi),
            )
            .build()
            .await?,
    );
    let signup_auth = auth.clone();
    router = router.route(
        "/__test/stripe-subscription-signup-state",
        axum::routing::get(move |Query(query): Query<SignupStateQuery>| {
            let auth = signup_auth.clone();
            async move {
                signup_state(&auth, &query.email)
                    .await
                    .map(Json)
                    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))
            }
        }),
    );
    let diagnostics = events.diagnostics.clone();
    let plan_loads = events.plan_loads.clone();
    let subscription_router =
        auth.clone()
            .axum_router()
            .with_state(auth.clone())
            .layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    plan_loads.store(0, Ordering::Relaxed);
                    let subscriber = tracing_subscriber::registry().with(diagnostics.clone());
                    next.run(request).with_subscriber(subscriber)
                },
            ));
    let reset = StripeFixtureReset {
        auth,
        subscriptions: store,
        events,
    };
    Ok((router.nest(path, subscription_router), reset))
}
