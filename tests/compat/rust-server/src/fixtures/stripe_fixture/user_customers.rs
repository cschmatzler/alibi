use super::organization::{field, signup, stripe_diagnostics};
use crate::fixtures::startup_diagnostics_fixture::DiagnosticLog;
use alibi::endpoint::EndpointCall;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{
    EmailPasswordPlugin, OrganizationPlugin, StripeApi, StripeApiError, StripePlugin,
    StripeUserCustomerHooks,
};
use alibi::store::{
    AdapterAfterHook, AdapterEvent, StatelessSchema, UserUpdateHook, UserUpdateHookResult,
};
use alibi::utils::json::{JsObject, JsValue};
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthError, AuthPlugin, AuthResult, HttpMethod, UserView,
};
use axum::Json;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;

const CUSTOMER: &str = "stripeCustomerId";
const CASES: [&str; 10] = [
    "fresh",
    "existing",
    "blocked",
    "refused",
    "unverified",
    "foreign",
    "malformed",
    "null",
    "parameter-error",
    "deleted",
];

fn email(name: &str) -> String {
    format!("{name}@stripe-fixture.test")
}

#[derive(Clone, Default)]
struct StripeUsers(Arc<Mutex<Vec<String>>>);

impl StripeUsers {
    fn log(&self, phase: &str, value: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!("{phase}:{value}"));
    }
}

#[async_trait::async_trait]
impl AuthPlugin<StatelessSchema> for StripeUsers {
    fn name(&self) -> &'static str {
        "stripe-user-observer"
    }
    fn routes(&self) -> Vec<alibi::AuthRoute> {
        Vec::new()
    }

    async fn on_init(&self, init: &mut alibi::AuthInitContext<StatelessSchema>) -> AuthResult<()> {
        init.register_user_create_transform(|mut user| {
            if ["existing", "foreign", "malformed"]
                .iter()
                .any(|name| user.email.as_deref() == Some(email(name).as_str()))
            {
                user.email_verified = Some(true);
            }
            Ok(user)
        });
        init.register_user_update_hook(Arc::new(self.clone()));
        init.register_adapter_after_hook(Arc::new(self.clone()));
        Ok(())
    }

    async fn on_request(
        &self,
        _: &alibi::AuthRequest,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<alibi::AuthResponse>> {
        Ok(None)
    }
}

#[async_trait::async_trait]
impl UserUpdateHook<StatelessSchema> for StripeUsers {
    async fn before_update(
        &self,
        _: &str,
        data: &JsObject,
        _: &AuthContext<StatelessSchema>,
        _: Option<&dyn alibi::AuthTransaction<StatelessSchema>>,
    ) -> AuthResult<UserUpdateHookResult> {
        if let Some(id) = data.get(CUSTOMER).and_then(JsValue::as_str) {
            self.log("before", id);
            if id == "cus_blocked" {
                return Err(AuthError::internal("Fixture blocks the user update"));
            }
        }
        Ok(UserUpdateHookResult::Continue)
    }
}

#[async_trait::async_trait]
impl AdapterAfterHook<StatelessSchema> for StripeUsers {
    async fn after_write(
        &self,
        event: &AdapterEvent<StatelessSchema>,
        _: &dyn alibi::AuthStore<StatelessSchema>,
    ) -> AuthResult<()> {
        let AdapterEvent::UserUpdated(user) = event else {
            return Ok(());
        };
        let user = UserView::from(user);
        if let Some(id) = user
            .extension_fields
            .get(CUSTOMER)
            .and_then(JsValue::as_str)
        {
            self.log("after", id);
        }
        Ok(())
    }
}

fn remote_error() -> StripeApiError {
    StripeApiError {
        code: None,
        message: "Unexpected Stripe user fixture call".into(),
    }
}

#[async_trait::async_trait]
impl StripeApi for StripeUsers {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        params: &[(&str, &str)],
    ) -> Result<Value, StripeApiError> {
        let param = |name| {
            params
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        };
        match (method, path) {
            (HttpMethod::Get, ["customers", "search"]) => {
                let query = param("query").ok_or_else(remote_error)?;
                let name = CASES
                    .into_iter()
                    .find(|name| query.contains(&email(name)))
                    .ok_or_else(remote_error)?;
                self.log("search", name);
                Ok(match name {
                    "existing" => json!({"data":[{"id":"cus_existing", "email":email(name)}]}),
                    "unverified" => json!({"data":[{"id":"cus_previous", "email":email(name)}]}),
                    "foreign" => {
                        json!({"data":[{"id":"cus_other_owner", "email":email(name), "metadata":{"userId":"another-user"}}]})
                    }
                    "malformed" => json!({}),
                    "null" => json!({"data":[null]}),
                    _ => json!({"data":[]}),
                })
            }
            (HttpMethod::Get, ["customers"]) => {
                if param("email") != Some(email("malformed").as_str())
                    || param("limit") != Some("100")
                {
                    return Err(remote_error());
                }
                let cursor = param("starting_after");
                self.log("list:malformed", cursor.unwrap_or("first"));
                match cursor {
                    None => Ok(json!({
                        "data":[{"id":"cus_organization","metadata":{"customerType":"organization"}}],
                        "has_more":true,
                    })),
                    Some("cus_organization") => Ok(json!({
                        "data":[{"id":"cus_malformed","email":email("malformed")}],
                        "has_more":false,
                    })),
                    _ => Err(remote_error()),
                }
            }
            (HttpMethod::Post, ["customers"]) => {
                let name = param("name").ok_or_else(remote_error)?;
                if param("email") != Some(email(name).as_str())
                    || param("description") != Some("callback default")
                    || param("metadata[customerType]") != Some("user")
                    || param("metadata[userId]")
                        .is_none_or(|value| value.is_empty() || value == "ignored")
                {
                    return Err(remote_error());
                }
                self.log("create", name);
                Ok(json!({"id":format!("cus_{name}"),"email":email(name)}))
            }
            (HttpMethod::Get, ["customers", id]) => {
                let name = id.strip_prefix("cus_").ok_or_else(remote_error)?;
                self.log("retrieve", id);
                if name == "deleted" {
                    return Ok(json!({"id": id, "deleted": true}));
                }
                Ok(json!({"id": id,"email":email(name)}))
            }
            _ => Err(remote_error()),
        }
    }
}

#[async_trait::async_trait]
impl StripeUserCustomerHooks for StripeUsers {
    async fn create_parameters(
        &self,
        user: &UserView,
        _: &EndpointCall,
    ) -> AuthResult<Map<String, Value>> {
        self.log("parameters", user.name.as_deref().unwrap_or_default());
        if user.name.as_deref() == Some("parameter-error") {
            return Err(AuthError::internal("Fixture rejects creation parameters"));
        }
        Ok(Map::from_iter([
            ("name".into(), json!("ignored")),
            ("email".into(), json!("ignored")),
            ("description".into(), json!("callback default")),
            (
                "metadata".into(),
                json!({"userId":"ignored","customerType":"organization"}),
            ),
        ]))
    }

    async fn customer_ready(
        &self,
        customer: &Value,
        user: &UserView,
        _: &EndpointCall,
    ) -> AuthResult<()> {
        let id = field(customer, "id")?;
        if user
            .extension_fields
            .get(CUSTOMER)
            .and_then(JsValue::as_str)
            != Some(id)
            || user.name.as_deref() != id.strip_prefix("cus_")
        {
            return Err(AuthError::internal("Invalid Stripe user callback data"));
        }
        self.log("ready", id);
        if id == "cus_refused" {
            return Err(AuthError::internal("Fixture rejects the ready callback"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum OrganizationOrder {
    Before,
    After,
    Missing,
}

async fn observe(
    config: AuthConfig,
    names: &[&str],
    organization: Option<OrganizationOrder>,
) -> AuthResult<Value> {
    let remote = StripeUsers::default();
    let mut builder = AuthBuilder::in_memory(config.base_path("/api/auth"))
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false));
    if matches!(organization, Some(OrganizationOrder::Before)) {
        builder = builder.plugin(OrganizationPlugin::new());
    }
    builder = builder.plugin(
        StripePlugin::new("whsec_compat_fixture")
            .api(remote.clone())
            .create_customer_on_signup(true)
            .organizations(organization.is_some())
            .user_customer_hooks(remote.clone()),
    );
    if matches!(organization, Some(OrganizationOrder::After)) {
        builder = builder.plugin(OrganizationPlugin::new());
    }
    let logs = DiagnosticLog::default();
    let subscriber = stripe_diagnostics(&logs);
    let auth = builder
        .plugin(remote.clone())
        .build()
        .with_subscriber(subscriber.clone())
        .await?;
    let mut links = Map::new();
    for &name in names {
        let (_, created) = signup(&auth, name, &email(name))
            .with_subscriber(subscriber.clone())
            .await?;
        let id = field(&created["user"], "id")?;
        let user = auth
            .context()
            .database
            .get_user_by_id(id)
            .await?
            .ok_or_else(|| AuthError::internal("Fixture user was not stored"))?;
        _ = links.insert(
            name.into(),
            json!(
                user.extension_fields
                    .get(CUSTOMER)
                    .and_then(JsValue::as_str)
            ),
        );
    }
    let calls = remote
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(json!({"calls": &*calls, "links": links, "logs": logs.entries()}))
}

pub(super) async fn probe(config: AuthConfig) -> AuthResult<Json<Value>> {
    let mut customers = observe(config.clone(), &CASES, None).await?;
    let mut organizations = Map::new();
    for (name, order) in [
        ("before", OrganizationOrder::Before),
        ("after", OrganizationOrder::After),
        ("missing", OrganizationOrder::Missing),
    ] {
        _ = organizations.insert(
            name.into(),
            observe(config.clone(), &["fresh"], Some(order)).await?,
        );
    }
    customers["organizations"] = Value::Object(organizations);
    Ok(Json(customers))
}
