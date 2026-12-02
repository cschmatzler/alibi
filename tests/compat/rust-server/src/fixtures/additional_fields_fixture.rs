//! Actual application columns, adapter callbacks and retained output observers.
use crate::additional_field_models::{
    ApplicationSchema, application_account, application_session, application_user,
    application_verification,
};
use crate::backend::entities::verification;
use alibi::field_policy::{FieldConfig, FieldConfigs};
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::magic_link::{
    MagicLinkConfig, MagicLinkDelivery, MagicLinkPlugin, SendMagicLink,
};
use alibi::plugins::{
    AccountManagementPlugin, EmailPasswordPlugin, EmailVerificationPlugin, OAuthPlugin,
    OpenApiPlugin, PasswordManagementPlugin, SessionManagementPlugin, UserManagementPlugin,
};
use alibi::seaorm::sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement};
use alibi::seaorm::{DatabaseHooks, HookControl};
use alibi::{
    AuthAccount, AuthInitContext, AuthPlugin, AuthRoute, AuthSession, AuthUser,
    store::{AdapterAfterHook, AdapterEvent, AuthStore},
    utils::json::JsValue,
};
use alibi::{AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::Query,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type Events = Arc<Mutex<Vec<Value>>>;
static MAPPER_RECEIPTS: Mutex<Vec<alibi::utils::json::JsValue>> = Mutex::new(Vec::new());
#[derive(Clone)]
struct Application {
    mode: &'static str,
    database: DatabaseConnection,
    events: Events,
    ready: Arc<tokio::sync::Notify>,
    pending: Arc<tokio::sync::Notify>,
    drained: Arc<tokio::sync::Notify>,
}
#[async_trait::async_trait]
impl SendMagicLink for Application {
    async fn send(
        &self,
        delivery: &MagicLinkDelivery,
        _context: &alibi::CallbackContext,
    ) -> AuthResult<()> {
        self.events.lock().expect("application delivery").push(json!({
            "phase":"delivery", "delivery":delivery, "metadataPresent":delivery.metadata.is_some()
        }));
        Ok(())
    }
}
#[derive(Clone)]
pub(crate) struct Fixture {
    applications: Vec<Application>,
}
impl Fixture {
    pub(crate) async fn reset(&self) -> AuthResult<()> {
        MAPPER_RECEIPTS
            .lock()
            .expect("application mapper receipts")
            .clear();
        for application in &self.applications {
            application
                .database
                .execute_unprepared(
                    "DELETE FROM app_session; DELETE FROM app_account; DELETE FROM \"verification\"; DELETE FROM app_user",
                )
                .await
                .map_err(db_error)?;
            application
                .events
                .lock()
                .expect("application receipts")
                .clear();
        }
        Ok(())
    }
}
fn db_error(error: alibi::seaorm::sea_orm::DbErr) -> AuthError {
    AuthError::internal(error.to_string())
}
fn fields(
    entity: &'static str,
    mode: &'static str,
    events: &Events,
    ready: &Arc<tokio::sync::Notify>,
    pending: &Arc<tokio::sync::Notify>,
    drained: &Arc<tokio::sync::Notify>,
) -> FieldConfigs {
    let output = matches!(mode, "output" | "cached" | "provider" | "issuer");
    let mut fields = FieldConfigs::new();
    for name in ["label", "hidden", "omitted"] {
        let mut field = FieldConfig::new(json!({"type":"string"}));
        if name != "omitted" {
            field = field.default_value(json!(format!(
                "{entity}-{}",
                if name == "label" { "initial" } else { "secret" }
            )));
        } else if output {
            field = field.default_value(json!("drop"));
        }
        if mode == "normal" && name == "label" {
            let events = events.clone();
            field.required = true;
            field = field.default_callback(move || {
                events
                    .lock()
                    .expect("application receipts")
                    .push(json!({"phase":"default","entity":entity,"field":"label"}));
                JsValue::from(json!(format!("{entity}-initial")))
            });
        }
        if output && name == "label" {
            let events = events.clone();
            field = field.validate_output(move |value| {
                events.lock().expect("application receipts").push(json!({"phase":"output-validation","entity":entity,"field":"label","value":value}));
                Err("Output validation must remain metadata".into())
            });
        }
        if mode == "cached" && entity == "session" && name == "label" {
            let events = events.clone();
            field = field.on_update(move || {
                events
                    .lock()
                    .expect("application receipts")
                    .push(json!({"phase":"on-update","entity":entity,"field":"label"}));
                JsValue::String("session-updated".into())
            });
        }
        if name == "hidden" {
            field = field.hidden();
        }
        if entity == "user" && name == "label" {
            field = field.field_name("user_label");
        }
        if output {
            let ready = ready.clone();
            let pending = pending.clone();
            let drained = drained.clone();
            let events = events.clone();
            field = field.transform_output(move |value| {
                let ready = ready.clone();
                let pending = pending.clone();
                let drained = drained.clone();
                let events = events.clone();
                async move {
                    let value = value.map(|value| value.to_json_value()).transpose()?;
                    events
                        .lock()
                        .expect("application receipts")
                        .push(json!({"phase":"output","entity":entity,"field":name,"value":value}));
                    tokio::task::yield_now().await;
                    if entity == "session" && name == "label" && matches!(value.as_ref().and_then(Value::as_str), Some("collection-slow" | "collection-slower")) {
                        let delay = if value.as_ref().and_then(Value::as_str) == Some("collection-slower") { 400 } else { 200 };
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        let request = alibi::hooks::current_request_hook_context();
                        let mut receipt = json!({"phase":"settled","entity":entity,"field":name,"value":value,"requestScoped":request.as_ref().is_some_and(|context| context.path.ends_with("/change-password"))});
                        if request.as_ref().is_some_and(|context| context.path.ends_with("/list-sessions")) {
                            receipt["requestPath"] = json!(request.as_ref().map(|context| context.path.rsplit("/api/auth").next().unwrap_or(&context.path)));
                        }
                        events.lock().expect("application receipts").push(receipt);
                    }
                    if entity == "session"
                        && name == "label"
                        && value.as_ref().and_then(Value::as_str) == Some("collection-coordinated-slow")
                    {
                        pending.notified().await;
                        let request = alibi::hooks::current_request_hook_context();
                        events.lock().expect("application receipts").push(json!({
                            "phase": "settled", "entity": entity, "field": name, "value": value,
                            "requestScoped": request.as_ref().is_some_and(|context| context.path.ends_with("/change-password")),
                            "requestPath": request.map(|context| context.path),
                        }));
                    }
                    if entity == "session"
                        && name == "omitted"
                        && value.as_ref().and_then(Value::as_str) == Some("collection-coordinated-slow")
                    {
                        drained.notify_one();
                    }
                    if entity == "session"
                        && name == "omitted"
                        && value.as_ref().and_then(Value::as_str) == Some("collection-ready")
                    {
                        ready.notify_one();
                    }
                    if entity == "session"
                        && name == "label"
                        && value.as_ref().and_then(Value::as_str) == Some("collection-coordinated-reject")
                    {
                        ready.notified().await;
                        return Err(AuthError::internal("application output failed"));
                    }
                    if name == "label" && matches!(value.as_ref().and_then(Value::as_str),Some("throw"|"collection-reject")) {
                        return Err(AuthError::internal("application output failed"));
                    }
                    Ok(match name {
                        "hidden" => Some(JsValue::from(json!(
                            value
                                .as_ref()
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_uppercase()
                        ))),
                        "omitted" => None,
                        _ => Some(JsValue::from(json!({"stored":value}))),
                    })
                }
            });
        }
        if mode == "plugin" && name == "label" {
            let events = events.clone();
            field = field.transform_output(move |value| {
                let events = events.clone();
                async move {
                    let value = value.map(|value| value.to_json_value()).transpose()?;
                    events.lock().expect("application receipts").push(json!({"phase":"configured-output","entity":entity,"field":"label","value":value}));
                    Ok(Some(JsValue::from(json!({"configured":value}))))
                }
            });
        }
        drop(fields.insert(name.into(), field));
    }
    if mode == "provider" && entity == "user" {
        if let Some(hidden) = fields.get_mut("hidden") {
            hidden.input = false;
        }
    }
    if entity == "user" {
        let mut readonly = FieldConfig::new(json!({"type":"string"}));
        if mode == "policy" {
            readonly = readonly.read_only();
        }
        if output {
            let events = events.clone();
            readonly = readonly
                .read_only()
                .default_value(json!("initial"))
                .on_update(|| JsValue::from(json!("updated")))
                .transform(move |value| {
                    let value = value.map(JsValue::to_json_value).transpose()?;
                    events.lock().expect("application receipts").push(
                        json!({"phase":"input","entity":entity,"field":"readonly","value":value}),
                    );
                    Ok(Some(JsValue::from(json!(format!(
                        "{}:bound",
                        value.as_ref().and_then(Value::as_str).unwrap_or_default()
                    )))))
                });
        }
        drop(fields.insert("readonly".into(), readonly));
    }
    if entity == "session" && mode == "async-validation" {
        let events = events.clone();
        let label = FieldConfig::new(json!({"type":"string"})).default_value(json!("session-initial")).validate_async(move |value| {
            events.lock().expect("application receipts").push(json!({"phase":"validation","entity":"session","field":"label","value":if matches!(&value,JsValue::Number(number) if *number==0.0) { json!(0) } else { serde_json::to_value(&value).expect("application value") },"negativeZero":matches!(&value,JsValue::Number(number) if *number==0.0 && number.is_sign_negative()),"infinite":matches!(&value,JsValue::Number(number) if !number.is_finite())}));
            async move { Ok(value) }
        });
        drop(fields.insert("label".into(), label));
    }
    if entity == "user" && matches!(mode, "policy" | "async-validation") {
        let mut label = FieldConfig::new(json!({"type":"string"})).field_name("user_label");
        label.required = mode == "policy";
        let validation_events = events.clone();
        if mode == "async-validation" {
            label = label.validate_async(move |value| {
                validation_events
                    .lock()
                    .expect("application receipts")
                    .push(
                        json!({"phase":"validation","entity":"user","field":"label","value":value}),
                    );
                async move { Ok(value) }
            });
        } else {
            label = label.validate(move |value| {
                validation_events
                    .lock()
                    .expect("application receipts")
                    .push(
                        json!({"phase":"validation","entity":"user","field":"label","value":value}),
                    );
                match value.as_str() {
                    Some(value) if value != "reject" => Ok(JsValue::from(json!(value.trim()))),
                    _ => Err("Label rejected".into()),
                }
            });
            let input_events = events.clone();
            label = label.transform_adapter_input(move |value| {
                input_events
                    .lock()
                    .expect("application receipts")
                    .push(json!({"phase":"input","entity":"user","field":"label","value":value}));
                async move {
                    tokio::task::yield_now().await;
                    if value.as_ref().and_then(JsValue::as_str) == Some("explode") {
                        return Err(AuthError::internal("application input failed"));
                    }
                    Ok(Some(JsValue::from(json!(format!(
                        "bound:{}",
                        value.as_ref().and_then(JsValue::as_str).unwrap_or_default()
                    )))))
                }
            });
        }
        drop(fields.insert("label".into(), label));
        drop(
            fields.insert(
                "hidden".into(),
                FieldConfig::new(json!({"type":"string"}))
                    .hidden()
                    .read_only()
                    .default_value(json!("user-secret")),
            ),
        );
    }
    fields
}
fn plugin_fields(entity: &'static str, application: &Application) -> FieldConfigs {
    if application.mode != "plugin" {
        return FieldConfigs::new();
    }
    let mut fields = FieldConfigs::new();
    drop(
        fields.insert(
            "label".into(),
            FieldConfig::new(json!({"type":"string"}))
                .default_value(json!(format!("plugin-{entity}")))
                .hidden(),
        ),
    );
    if entity == "user" {
        let events = application.events.clone();
        drop(fields.insert("role".into(),FieldConfig::new(json!({"type":"string"})).read_only().default_value(json!("plugin-role")).transform_output(move |value| {
            let events = events.clone();
            async move {
                let value = value.map(|value| value.to_json_value()).transpose()?;
                events.lock().expect("application receipts").push(json!({"phase":"plugin-output","entity":"user","field":"role","value":value}));
                Ok(Some(JsValue::from(json!(format!("observed:{}",value.as_ref().and_then(Value::as_str).unwrap_or("undefined"))))))
            }
        })));
    }
    fields
}
impl Application {
    fn record_completed(&self, request: &impl alibi::session::SessionRequest, path: &str) {
        let snapshot = alibi::session::cookie_cache::runtime::published_session_snapshot(request);
        let record = snapshot
            .as_ref()
            .map(|snapshot| json!({"user":snapshot.user(),"session":snapshot.session()}));
        let user_output = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.user_output());
        let session_output = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.session_output());
        self.events.lock().expect("application receipts").push(json!({
                "phase":"completed", "path":path, "record":record,
                "userOmittedPresent":snapshot.as_ref().map(|_| user_output.is_some_and(|output| output.contains_field("omitted"))),
                "userOmittedUndefined":snapshot.as_ref().map(|_| user_output.is_none_or(omitted_is_undefined)),
                "sessionOmittedPresent":snapshot.as_ref().map(|_| session_output.is_some_and(|output| output.contains_field("omitted"))),
                "sessionOmittedUndefined":snapshot.as_ref().map(|_| session_output.is_none_or(omitted_is_undefined))
            }));
    }
}
#[async_trait::async_trait]
impl alibi::endpoint::EndpointHook<ApplicationSchema> for Application {
    fn matches_after(
        &self,
        call: &alibi::endpoint::EndpointCall,
        _: &alibi::AuthContext<ApplicationSchema>,
        _: &alibi::endpoint::EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(self.mode == "cached" && call.request().is_none())
    }
    async fn after(
        &self,
        call: &alibi::endpoint::EndpointCall,
        _: &alibi::AuthContext<ApplicationSchema>,
        response: alibi::endpoint::EndpointResponse,
    ) -> AuthResult<alibi::endpoint::EndpointResponse> {
        self.record_completed(call, call.path().unwrap_or("/"));
        Ok(response)
    }
}
#[async_trait::async_trait]
impl AuthPlugin<ApplicationSchema> for Application {
    fn name(&self) -> &'static str {
        "application-adapter-observer"
    }
    fn user_fields(&self) -> FieldConfigs {
        plugin_fields("user", self)
    }
    fn account_fields(&self) -> FieldConfigs {
        plugin_fields("account", self)
    }
    fn session_fields(&self) -> FieldConfigs {
        plugin_fields("session", self)
    }
    fn verification_fields(&self) -> FieldConfigs {
        if self.mode != "verification" {
            return FieldConfigs::new();
        }
        FieldConfigs::from([
            (
                "label".into(),
                FieldConfig::new(json!({"type":"string"}))
                    .field_name("plugin_label_cell")
                    .default_value(JsValue::String("plugin-label".into())),
            ),
            (
                "pluginMarker".into(),
                FieldConfig::new(json!({"type":"string"}))
                    .field_name("marker_cell")
                    .default_value(JsValue::String("plugin-default".into()))
                    .on_update(|| JsValue::String("plugin-updated".into()))
                    .transform_output(|value| async move {
                        Ok(value.and_then(|value| {
                            value
                                .as_str()
                                .map(|text| JsValue::String(text.to_uppercase().into()))
                        }))
                    }),
            ),
        ])
    }
    fn endpoint_hooks(&self) -> Vec<&dyn alibi::endpoint::EndpointHook<ApplicationSchema>> {
        vec![self]
    }
    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }
    async fn on_request(
        &self,
        _: &alibi::AuthRequest,
        _: &alibi::AuthContext<ApplicationSchema>,
    ) -> AuthResult<Option<alibi::AuthResponse>> {
        Ok(None)
    }
    async fn after_request(
        &self,
        request: &alibi::AuthRequest,
        _: &alibi::AuthContext<ApplicationSchema>,
        response: alibi::AuthResponse,
    ) -> AuthResult<alibi::AuthResponse> {
        if self.mode == "cached" {
            self.record_completed(request, request.path());
        }
        Ok(response)
    }
    async fn on_init(&self, context: &mut AuthInitContext<ApplicationSchema>) -> AuthResult<()> {
        context.register_adapter_after_hook(Arc::new(self.clone()));
        Ok(())
    }
}
fn omitted_is_undefined(output: &alibi::AdapterOutput) -> bool {
    output
        .values()
        .get("omitted")
        .is_none_or(alibi::utils::json::JsValue::is_undefined)
}

#[async_trait::async_trait]
impl alibi::CookieCacheVersionResolver for Application {
    async fn resolve(&self, context: &alibi::CacheVersionContext) -> AuthResult<String> {
        let user_output = context.user_output();
        let session_output = context.session_output();
        let user = serde_json::to_value(context.user())?;
        let session = serde_json::to_value(context.session())?;
        self.events.lock().expect("application receipts").push(json!({
            "phase":"version", "user":user,"session":session,
            "userOmittedPresent":user_output.is_some_and(|output| output.contains_field("omitted")),
            "userOmittedUndefined":user_output.map_or_else(|| user.get("omitted").is_none(), omitted_is_undefined),
            "sessionOmittedPresent":session_output.is_some_and(|output| output.contains_field("omitted")),
            "sessionOmittedUndefined":session_output.map_or_else(|| session.get("omitted").is_none(), omitted_is_undefined)
        }));
        tokio::task::yield_now().await;
        Ok(format!(
            "fields:{}:{}",
            user["label"]["stored"].as_str().unwrap_or_default(),
            session["label"]["stored"].as_str().unwrap_or_default()
        ))
    }
}
#[async_trait::async_trait]
impl AdapterAfterHook<ApplicationSchema> for Application {
    async fn after_write(
        &self,
        event: &AdapterEvent<ApplicationSchema>,
        database: &dyn AuthStore<ApplicationSchema>,
    ) -> AuthResult<()> {
        let (entity, action, owner, record, omitted_present, omitted_undefined) = match event {
            AdapterEvent::UserCreated(record) | AdapterEvent::UserUpdated(record) => (
                "user",
                if matches!(event, AdapterEvent::UserCreated(_)) {
                    "create"
                } else {
                    "update"
                },
                record.id().into_owned(),
                serde_json::to_value(record)?,
                record.raw_snapshot().contains_field("omitted"),
                record.raw_snapshot().field_is_undefined("omitted"),
            ),
            AdapterEvent::SessionCreated(record) | AdapterEvent::SessionUpdated(record) => (
                "session",
                if matches!(event, AdapterEvent::SessionCreated(_)) {
                    "create"
                } else {
                    "update"
                },
                record.user_id().into_owned(),
                serde_json::to_value(record)?,
                record.raw_snapshot().contains_field("omitted"),
                record.raw_snapshot().field_is_undefined("omitted"),
            ),
            AdapterEvent::AccountCreated(record) | AdapterEvent::AccountUpdated(record) => (
                "account",
                if matches!(event, AdapterEvent::AccountCreated(_)) {
                    "create"
                } else {
                    "update"
                },
                record.user_id().into_owned(),
                serde_json::to_value(record)?,
                record.raw_snapshot().contains_field("omitted"),
                record.raw_snapshot().field_is_undefined("omitted"),
            ),
        };
        if self.mode == "cached"
            && entity == "session"
            && action == "update"
            && record["label"]["stored"] == "after-error"
        {
            return Err(AuthError::internal("application after failed"));
        }
        let users = usize::from(database.get_user_by_id(&owner).await?.is_some());
        let accounts = database.get_user_accounts(&owner).await?.len();
        let sessions = database.get_user_sessions(&owner).await?.len();
        self.events.lock().expect("application receipts").push(json!({"phase":"after","entity":entity,"action":action,"record":record,"omittedPresent":omitted_present,"omittedUndefined":omitted_undefined,"persisted":{"users":users,"accounts":accounts,"sessions":sessions}}));
        Ok(())
    }
}
#[async_trait::async_trait]
impl DatabaseHooks<ApplicationSchema, crate::backend::Backend> for Application {
    async fn after_update_session_missing(
        &self,
        _: &str,
        _: &crate::backend::HookContext<'_>,
    ) -> AuthResult<()> {
        if self.mode == "cached" {
            self.events
                .lock()
                .expect("application receipts")
                .push(json!({"phase":"after","entity":"session","action":"update","record":null}));
        }
        Ok(())
    }
    async fn before_update_session(
        &self,
        token: &str,
        fields: &mut alibi::field_policy::FieldValues,
        _: &crate::backend::HookContext<'_>,
    ) -> AuthResult<HookControl> {
        if self.mode != "cached" {
            return Ok(HookControl::Continue);
        }
        self.events
            .lock()
            .expect("application receipts")
            .push(json!({"phase":"before","entity":"session","fields":fields}));
        let stored = crate::backend::rows::<application_session::Model>(
            &self.database,
            "SELECT * FROM app_session WHERE \"token\" = ? LIMIT 1",
            vec![token.to_owned()],
        )
        .await
        .map_err(db_error)?
        .pop();
        let command = fields.get("hidden").and_then(JsValue::as_str).or_else(|| {
            if fields.get("label").is_none() {
                stored.as_ref().and_then(|row| row.hidden.as_deref())
            } else {
                None
            }
        });
        match command {
            Some("cancel") => return Ok(HookControl::Cancel),
            Some("ordinary-error") => return Err(AuthError::internal("application before failed")),
            Some("api-error") => {
                return Err(AuthError::Upstream {
                    status: 403,
                    code: "APP_DENIED",
                    message: "Application denied",
                });
            }
            Some("delete") => {
                self.database
                    .execute_raw(Statement::from_sql_and_values(
                        DbBackend::Sqlite,
                        "DELETE FROM app_session WHERE \"token\" = ?",
                        [token.into()],
                    ))
                    .await
                    .map_err(db_error)?;
            }
            Some(value @ ("after-error" | "throw")) => {
                let value = value.to_owned();
                drop(fields.insert("label".into(), JsValue::String(value.into())));
            }
            Some("mutate") => {
                drop(fields.insert("label".into(), JsValue::String("hook-updated".into())));
            }
            _ => {}
        }
        Ok(HookControl::Continue)
    }
}
async fn verification_operation<S: alibi::AuthSchema>(
    auth: Arc<alibi::Alibi<S>>,
    input: Value,
) -> AuthResult<Json<Value>> {
    let service = auth.context().verifications();
    let identifier = input["identifier"].as_str().unwrap_or_default();
    let additional_fields = || -> AuthResult<alibi::field_policy::FieldValues> {
        match input.get("fields") {
            Some(fields) => Ok(serde_json::from_value(fields.clone())?),
            None => Ok(Default::default()),
        }
    };
    let candidate = || -> AuthResult<alibi::verification::VerificationCreation> {
        let mut data = alibi::verification::VerificationCreation::from(alibi::CreateVerification {
            identifier: identifier.into(),
            value: "proof".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(2),
        });
        data.id = Some(identifier.into());
        data.additional_fields = additional_fields()?;
        Ok(data)
    };
    let snapshot = match input["operation"].as_str() {
        Some("create") => service.create(candidate()?).await?,
        Some("reserve") => return Ok(Json(json!(service.reserve(candidate()?.data()).await?))),
        Some("transaction-create" | "transaction-rollback") => {
            let store = auth.store().clone();
            let candidate = candidate()?;
            let rollback = input["operation"] == "transaction-rollback";
            let result = alibi::store::transaction(store.as_ref(), move |tx| {
                Box::pin(async move {
                    let snapshot = auth
                        .context()
                        .verifications()
                        .create_in_transaction(tx, candidate)
                        .await?;
                    if rollback {
                        return Err(AuthError::bad_request("fixture verification rollback"));
                    }
                    Ok(snapshot)
                })
            })
            .await;
            if matches!(&result, Err(AuthError::BadRequest(message)) if message == "fixture verification rollback")
            {
                return Ok(Json(json!({"rolledBack":true})));
            }
            result?
        }
        Some("update") => {
            service
                .update(
                    identifier,
                    alibi::UpdateVerification {
                        additional_fields: additional_fields()?,
                        ..Default::default()
                    },
                )
                .await?
        }
        Some("find") => service.find(identifier).await?,
        Some("consume") => service.consume(identifier).await?,
        Some("try-consume") => {
            return Ok(Json(
                json!({"rejected":service.consume(identifier).await.is_err()}),
            ));
        }
        _ => return Err(AuthError::bad_request("Unknown verification operation")),
    };
    Ok(Json(match snapshot {
        Some(snapshot) => snapshot.data().to_json_value()?,
        None => Value::Null,
    }))
}

fn verification_fields() -> FieldConfigs {
    let output = |value: Option<JsValue>| async move {
        Ok(Some(JsValue::Object(
            value
                .into_iter()
                .map(|value| ("stored".into(), value))
                .collect(),
        )))
    };
    FieldConfigs::from([
        (
            "label".into(),
            FieldConfig::new(json!({"type":"string"}))
                .field_name("label_cell")
                .default_value(JsValue::String("initial".into()))
                .transform(|value| {
                    Ok(value
                        .and_then(JsValue::as_str)
                        .map(|value| JsValue::String(format!("{value}:bound").into())))
                })
                .transform_output(move |value| async move {
                    if value.as_ref().and_then(JsValue::as_str) == Some("reject") {
                        return Err(AuthError::internal(
                            "verification field projection rejected",
                        ));
                    }
                    output(value).await
                }),
        ),
        (
            "rotated".into(),
            FieldConfig::new(json!({"type":"string"}))
                .on_update(|| JsValue::String("renewed".into())),
        ),
        (
            "payload".into(),
            FieldConfig::new(json!({"type":"json"})).transform_output(output),
        ),
        (
            "labels".into(),
            FieldConfig::new(json!({"type":"string[]"})),
        ),
        (
            "flag".into(),
            FieldConfig::new(json!({"type":"boolean"})).transform_output(output),
        ),
    ])
}

async fn application(config: &AuthConfig, mode: &'static str) -> AuthResult<(Router, Application)> {
    let database = Database::connect(crate::sqlite_fixture::options())
        .await
        .map_err(db_error)?;
    for statement in crate::additional_field_models::TABLES {
        database
            .execute_unprepared(statement)
            .await
            .map_err(db_error)?;
    }
    let application = Application {
        mode,
        database: database.clone(),
        events: Events::default(),
        ready: Arc::default(),
        pending: Arc::default(),
        drained: Arc::default(),
    };
    let path = if mode == "normal" {
        "/__test/profiles/additional-fields/api/auth".to_owned()
    } else {
        format!("/__test/profiles/additional-{mode}-fields/api/auth")
    };
    let mut settings = config.clone().base_path(&path);
    settings.account.store_account_cookie = mode == "provider";
    if mode == "provider" {
        settings.account.cookie_max_age = Some(1.75);
        settings.session.cookie_cache = Some(alibi::CookieCacheConfig {
            enabled: false,
            max_age: 1.75,
            ..Default::default()
        });
        settings.advanced.cookies.insert(
            "account_data".into(),
            alibi::config::CookieOverride {
                name: None,
                attributes: alibi::config::CookieAttributes {
                    max_age: None,
                    http_only: Some(false),
                    same_site: Some(alibi::config::SameSite::Strict),
                    ..Default::default()
                },
            },
        );
    }
    settings.user.additional_fields = fields(
        "user",
        mode,
        &application.events,
        &application.ready,
        &application.pending,
        &application.drained,
    );
    settings.account.additional_fields = fields(
        "account",
        mode,
        &application.events,
        &application.ready,
        &application.pending,
        &application.drained,
    );
    for name in ["password", "accessToken"] {
        drop(
            settings
                .account
                .additional_fields
                .insert(name.into(), FieldConfig::new(json!({"type":"string"}))),
        );
    }
    settings.session.additional_fields = fields(
        "session",
        mode,
        &application.events,
        &application.ready,
        &application.pending,
        &application.drained,
    );
    if mode == "verification" {
        settings.verification.additional_fields = verification_fields();
    }
    if mode == "cached" {
        settings.session.cookie_cache = Some(alibi::CookieCacheConfig {
            enabled: true,
            version: Some(alibi::CookieCacheVersion::Resolver(Arc::new(
                application.clone(),
            ))),
            ..Default::default()
        });
    }
    let mut builder = AuthBuilder::<ApplicationSchema>::new(settings.clone())
        .store(
            crate::backend::store::<ApplicationSchema>(settings, database)
                .hook(application.clone()),
        )
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(SessionManagementPlugin::new())
        .plugin(AccountManagementPlugin::new())
        .plugin(PasswordManagementPlugin::new())
        .plugin(
            UserManagementPlugin::new()
                .change_email_enabled(true)
                .delete_user_enabled(true),
        )
        .plugin(EmailVerificationPlugin::new())
        .plugin(if mode == "provider" {
            let mut options = alibi::plugins::oauth::AtlassianOptions::new(
                "fixture-social-client",
                "fixture-social-secret",
            );
            options.user_info_endpoint = Some(format!("{}/__test/atlassian/me", config.base_url));
            options.map_profile_to_user = Some(|profile| {
                MAPPER_RECEIPTS
                    .lock()
                    .map_err(|error| error.to_string())?
                    .push(profile.clone());
                Ok(alibi::plugins::oauth::OAuthUserInfo {
                    additional_fields: alibi::utils::json::JsObject::from_iter([
                        ("label".into(), profile["nickname"].clone()),
                        ("hidden".into(), json!("provider-cannot-set-hidden").into()),
                        ("unknown".into(), json!("provider-unknown").into()),
                    ]),
                    id: "mapped-public-id-184".into(),
                    email: profile["email"].as_str().unwrap_or_default().into(),
                    name: Some(
                        format!("Mapped {}", profile["name"].as_str().unwrap_or_default()).into(),
                    ),
                    image: profile["picture"]
                        .as_str()
                        .map(str::to_owned)
                        .map(Into::into),
                    email_verified: true,
                }
                .public_profile(true))
            });
            let mut provider =
                alibi::plugins::oauth::OAuthProvider::atlassian_with_options(options);
            provider.token_url = format!("{}/__test/atlassian/token", config.base_url);
            provider.override_user_info_on_sign_in = true;
            OAuthPlugin::new().add_provider("atlassian", provider)
        } else {
            OAuthPlugin::new()
        })
        .plugin(OpenApiPlugin::new());
    if mode != "normal" {
        builder = builder.plugin(application.clone());
    }
    if mode == "issuer" {
        builder = builder.plugin(MagicLinkPlugin::new(MagicLinkConfig {
            send_magic_link: Some(Arc::new(application.clone())),
            ..Default::default()
        }));
    }
    let auth = Arc::new(builder.build().await?);
    let control = auth.clone();
    let mut router = Router::new().nest(&path, auth.clone().axum_router().with_state(auth.clone()));
    if mode == "verification" {
        let database = application.database.clone();
        router = router.route(
            "/__test/additional-fields/verification",
            post(move |Json(input): Json<Value>| {
                let auth = auth.clone();
                let database = database.clone();
                async move {
                    let identifier = input["identifier"].as_str().unwrap_or_default();
                    match input["operation"].as_str() {
                        Some("replace-label") => {
                            use alibi::seaorm::sea_orm::Statement;
                            let label = input["fields"]["label"].as_str().unwrap_or_default();
                            let result = database.execute_raw(Statement::from_sql_and_values(
                                DbBackend::Sqlite,
                                "UPDATE \"verification\" SET label_cell = ? WHERE identifier = ?",
                                [label.to_owned().into(), identifier.to_owned().into()],
                            )).await.map_err(db_error)?;
                            return Ok(Json(json!({"rows":result.rows_affected()})));
                        }
                        Some("physical") => {
                            let rows = crate::backend::rows::<application_verification::Model>(
                                &database,
                                "SELECT * FROM \"verification\" WHERE identifier = ?",
                                vec![identifier.to_owned()],
                            )
                            .await
                            .map_err(db_error)?;
                            return Ok(Json(rows.first().map_or(Value::Null, |row| json!({
                            "label_cell":row.label,"rotated":row.rotated,"payload":row.payload,
                            "labels":row.labels,"flag":row.flag.map(u8::from),"marker_cell":row.plugin_marker,
                        }))));
                        }
                        _ => verification_operation(auth, input).await,
                    }
                }
            }),
        );
    }
    let router = router.route(&format!("/__test/additional-fields/{mode}/update-session"), post(move |Json(input): Json<Value>| {
        let auth = control.clone();
        async move {
            let headers = input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap());
            let endpoint = alibi::endpoint::ServerEndpoint::<JsValue>::new("session-management", "updateSession")
                .with_body(&input["body"])?
                .with_query(&json!({"disableRefresh":true}))?;
            let output = auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers, ..Default::default() }).await
                .map_err(|error| error.error)?;
            let mut headers: std::collections::HashMap<_,_> = output.headers().iter().map(|(name,value)|(name.to_ascii_lowercase(),value.clone())).collect();
            let cookies: Vec<_> = output.headers().get_all("set-cookie").cloned().collect();
            if !cookies.is_empty() { drop(headers.insert("set-cookie".into(),cookies.join(", "))); }
            Ok::<_,AuthError>(Json(json!({"result":{"ok":true,"value":{"response":output.value(),"headers":headers,"cookies":cookies}}})))
        }
    }));
    Ok((router, application))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RewindInput {
    token: String,
    expires_at: chrono::DateTime<chrono::Utc>,
    hidden: Option<String>,
    label: Option<String>,
    omitted: Option<String>,
    #[serde(default)]
    release_collection: bool,
}
#[derive(Deserialize)]
struct StateQuery {
    profile: Option<String>,
}
impl Application {
    async fn state(&self) -> AuthResult<Value> {
        let users = crate::backend::rows::<application_user::Model>(
            &self.database,
            "SELECT * FROM app_user",
            vec![],
        )
        .await
        .map_err(db_error)?;
        let sessions = crate::backend::rows::<application_session::Model>(
            &self.database,
            "SELECT * FROM app_session",
            vec![],
        )
        .await
        .map_err(db_error)?;
        let accounts = crate::backend::rows::<application_account::Model>(
            &self.database,
            "SELECT * FROM app_account",
            vec![],
        )
        .await
        .map_err(db_error)?;
        let verifications = crate::backend::rows::<verification::Model>(
            &self.database,
            "SELECT * FROM \"verification\"",
            vec![],
        )
        .await
        .map_err(db_error)?;
        let verifications: Vec<Value> = verifications
            .into_iter()
            .map(|row| {
                json!({
                    "id":row.id,"identifier":row.identifier,"value":row.value,
                    "expiresAt":row.expires_at,"createdAt":row.created_at,"updatedAt":row.updated_at
                })
            })
            .collect();
        let events = self.events.lock().expect("application receipts").clone();
        let mut state = json!({"users":users,"sessions":sessions,"accounts":accounts,"verifications":verifications,"events":events});
        if self.mode == "provider" {
            let receipts = MAPPER_RECEIPTS.lock().expect("application mapper receipts");
            state["mapperReceipts"] =
                alibi::utils::json::JsValue::Array(receipts.clone()).to_json_value()?;
        }
        Ok(state)
    }
}
pub(crate) async fn router(config: &AuthConfig) -> AuthResult<(Router, Fixture)> {
    let mut memory_config = config
        .clone()
        .base_path("/__test/profiles/verification-memory/api/auth");
    memory_config.verification.additional_fields = verification_fields();
    let memory = Arc::new(AuthBuilder::in_memory(memory_config).build().await?);
    let mut router = Router::new().route(
        "/__test/additional-fields/verification-memory",
        post(move |Json(input): Json<Value>| verification_operation(memory.clone(), input)),
    );
    let mut applications = Vec::new();
    let mut states = std::collections::HashMap::new();
    for mode in [
        "normal",
        "output",
        "policy",
        "async-validation",
        "cached",
        "plugin",
        "provider",
        "issuer",
        "verification",
    ] {
        let (application_router, application) = application(config, mode).await?;
        router = router.merge(application_router);
        drop(states.insert(mode, application.clone()));
        applications.push(application);
    }
    let operator_states = states.clone();
    let router = router
        .route(
            "/__test/additional-fields/rewind-session",
            post(
                move |Query(query): Query<StateQuery>, Json(input): Json<RewindInput>| {
                    let application = operator_states
                        .get(query.profile.as_deref().unwrap_or("normal"))
                        .cloned();
                    async move {
                        let application = application
                            .ok_or_else(|| AuthError::bad_request("Unknown application"))?;
                        if let Some(label) = input.label {
                            application
                                .database
                                .execute_raw(Statement::from_sql_and_values(
                                    DbBackend::Sqlite,
                                    "UPDATE app_session SET label = ? WHERE \"token\" = ?",
                                    [label.into(), input.token.clone().into()],
                                ))
                                .await
                                .map_err(db_error)?;
                        }
                        if input.release_collection {
                            application.pending.notify_one();
                            application.drained.notified().await;
                        }
                        if let Some(omitted) = input.omitted {
                            application
                                .database
                                .execute_raw(Statement::from_sql_and_values(
                                    DbBackend::Sqlite,
                                    "UPDATE app_session SET omitted = ? WHERE \"token\" = ?",
                                    [omitted.into(), input.token.clone().into()],
                                ))
                                .await
                                .map_err(db_error)?;
                        }
                        if let Some(hidden) = input.hidden {
                            application
                                .database
                                .execute_raw(Statement::from_sql_and_values(
                                    DbBackend::Sqlite,
                                    "UPDATE app_session SET hidden = ? WHERE \"token\" = ?",
                                    [hidden.into(), input.token.clone().into()],
                                ))
                                .await
                                .map_err(db_error)?;
                        }
                        application
                            .database
                            .execute_raw(Statement::from_sql_and_values(
                                DbBackend::Sqlite,
                                "UPDATE app_session SET \"expiresAt\" = ? WHERE \"token\" = ?",
                                [input.expires_at.into(), input.token.into()],
                            ))
                            .await
                            .map_err(db_error)?;
                        Ok::<_, AuthError>(Json(application.state().await?))
                    }
                },
            ),
        )
        .route(
            "/__test/additional-fields/state",
            get(move |Query(query): Query<StateQuery>| {
                let application = states
                    .get(query.profile.as_deref().unwrap_or("normal"))
                    .cloned();
                async move {
                    let Some(application) = application else {
                        return Ok::<_, AuthError>((
                            axum::http::StatusCode::NOT_FOUND,
                            Json(json!({"message":"Unknown application"})),
                        ));
                    };
                    Ok((axum::http::StatusCode::OK, Json(application.state().await?)))
                }
            }),
        );
    Ok((router, Fixture { applications }))
}
