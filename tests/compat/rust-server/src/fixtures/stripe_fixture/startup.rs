use super::FixtureStripeApi;
use crate::fixtures::startup_diagnostics_fixture::DiagnosticLog;
use alibi::plugins::{
    OrganizationPlugin, StripePlan, StripePlanSource, StripePlugin, StripeSubscriptions,
};
use alibi::{AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::Json;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

fn plans(price: &str) -> Vec<StripePlan> {
    vec![StripePlan {
        name: "Fixture".into(),
        price_id: Some("price_base".into()),
        seat_price_id: Some(price.into()),
        ..Default::default()
    }]
}

struct DeferredPlans {
    release: Arc<Notify>,
    calls: Arc<AtomicUsize>,
    reject: bool,
}

#[async_trait::async_trait]
impl StripePlanSource for DeferredPlans {
    async fn plans(&self) -> AuthResult<Vec<StripePlan>> {
        _ = self.calls.fetch_add(1, Ordering::SeqCst);
        self.release.notified().await;
        if self.reject {
            return Err(AuthError::internal("Fixture plan source failed"));
        }
        Ok(plans("price_seats"))
    }
}

async fn observe(config: AuthConfig, organizations: bool, mode: &str) -> AuthResult<Value> {
    let release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut stripe = StripePlugin::new("whsec_startup_fixture")
        .api(FixtureStripeApi)
        .organizations(organizations);
    let subscriptions = match mode {
        "no-subscriptions" => None,
        "empty-price" => Some(StripeSubscriptions::using_auth_store(plans(""))),
        "static" => Some(StripeSubscriptions::using_auth_store(plans("price_seats"))),
        _ => Some(StripeSubscriptions::using_auth_store(DeferredPlans {
            release: Arc::clone(&release),
            calls: Arc::clone(&calls),
            reject: mode == "rejected",
        })),
    };
    if let Some(subscriptions) = subscriptions {
        stripe = stripe.subscriptions(subscriptions);
    }
    let mut builder = AuthBuilder::without_database(config).plugin(stripe);
    if organizations {
        builder = builder.plugin(OrganizationPlugin::new());
    }
    let log = DiagnosticLog::default();
    let subscriber = tracing_subscriber::registry().with(log.clone());
    _ = tokio::time::timeout(
        Duration::from_secs(3),
        builder.build().with_subscriber(subscriber),
    )
    .await
    .map_err(|_| AuthError::internal("Stripe plan validation blocked startup"))??;
    let calls_before_release = calls.load(Ordering::SeqCst);
    let logs_before_release = log.entries();
    release.notify_one();
    if !organizations && matches!(mode, "deferred" | "rejected") {
        tokio::time::timeout(Duration::from_secs(3), async {
            while log.entries().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| AuthError::internal("Stripe plan validation did not finish"))?;
    }
    Ok(json!({
        "organizations": organizations,
        "mode": mode,
        "callsBeforeRelease": calls_before_release,
        "calls": calls.load(Ordering::SeqCst),
        "logsBeforeRelease": logs_before_release,
        "logs": log.entries(),
    }))
}

pub(super) async fn probe(config: AuthConfig) -> AuthResult<Json<Value>> {
    let mut cases = Vec::new();
    for organizations in [false, true] {
        for mode in [
            "no-subscriptions",
            "empty-price",
            "static",
            "deferred",
            "rejected",
        ] {
            cases.push(observe(config.clone(), organizations, mode).await?);
        }
    }
    Ok(Json(json!(cases)))
}
