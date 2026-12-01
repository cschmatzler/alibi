use alibi::AuthResult;
use alibi::plugins::test_utils::scim::{
    ScimCheckpointObserver, ScimLifecycleCheckpoint, ScimLifecycleOptions, ScimProjectionFailure,
    run_scim_lifecycle,
};
use axum::{Json, Router, response::IntoResponse, routing::post};
use serde::Deserialize;
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LifecycleInput {
    test_id: String,
    check_rollback: bool,
    observe_checkpoints: bool,
}

pub(super) fn router(base_url: &str, fails: Arc<AtomicBool>, running: Arc<AtomicBool>) -> Router {
    let base_url = format!("{base_url}/__test/profiles/scim");
    Router::new().route(
        "/__test/server-api/scim/lifecycle",
        post(move |Json(input): Json<LifecycleInput>| async move {
            let checkpoints = Checkpoints::default();
            let fails = ProjectionFailure(fails);
            let _running = RunningLifecycle::start(&running);
            let result = run_scim_lifecycle(ScimLifecycleOptions {
                base_url: &base_url,
                token: "group-reader",
                test_id: &input.test_id,
                projection_failure: input
                    .check_rollback
                    .then_some(&fails as &dyn ScimProjectionFailure),
                on_checkpoint: input
                    .observe_checkpoints
                    .then_some(&checkpoints as &dyn ScimCheckpointObserver),
            })
            .await;
            match result {
                Ok(result) => Json(json!({
                    "user": { "id": result.user_id, "location": result.user_location },
                    "group": { "id": result.group_id, "location": result.group_location },
                    "reprovisionedUser": { "id": result.reprovisioned_user_id },
                    "checkpoints": checkpoints.0.into_inner().unwrap(),
                    "failureEnabled": fails.0.load(Ordering::SeqCst),
                }))
                .into_response(),
                Err(error) => (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    error.to_string(),
                )
                    .into_response(),
            }
        }),
    )
}

struct RunningLifecycle<'a>(&'a AtomicBool);

impl<'a> RunningLifecycle<'a> {
    fn start(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for RunningLifecycle<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Checkpoints(Mutex<Vec<ScimLifecycleCheckpoint>>);

#[async_trait::async_trait]
impl ScimCheckpointObserver for Checkpoints {
    async fn observe(&self, checkpoint: ScimLifecycleCheckpoint) -> AuthResult<()> {
        self.0.lock().unwrap().push(checkpoint);
        Ok(())
    }
}

struct ProjectionFailure(Arc<AtomicBool>);

impl ScimProjectionFailure for ProjectionFailure {
    fn enable(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn disable(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
