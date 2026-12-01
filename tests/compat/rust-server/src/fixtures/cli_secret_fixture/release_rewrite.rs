use super::{CLI, build_cli, io_error, normalize_actions, observe_artifact};
use alibi::{AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use tokio::{process::Command, sync::Mutex};

#[derive(Deserialize)]
pub(super) struct RewriteCase {
    context: Value,
    replies: VecDeque<Value>,
}

#[derive(Default)]
struct Gateway {
    replies: VecDeque<Value>,
    requests: Vec<Value>,
}

async fn generate(
    State(gateway): State<Arc<Mutex<Gateway>>>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if let Some(headers) = body.get_mut("headers").and_then(Value::as_object_mut) {
        _ = headers.remove("user-agent");
    }
    let header = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let mut gateway = gateway.lock().await;
    gateway.requests.push(json!({
        "body": body,
        "model": header("ai-language-model-id"),
        "specification": header("ai-language-model-specification-version"),
        "protocol": header("ai-gateway-protocol-version"),
        "streaming": header("ai-language-model-streaming"),
        "authMethod": header("ai-gateway-auth-method"),
        "authenticated": header("authorization") == Some("Bearer fixture-token"),
    }));
    let Some(reply) = gateway.replies.pop_front() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Unexpected Gateway call" } })),
        );
    };
    if let Some(error) = reply.get("error") {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": error })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "content": [{ "type": "text", "text": reply.to_string() }],
            "finishReason": { "unified": "stop", "raw": "stop" },
            "usage": { "inputTokens": { "total": 3 }, "outputTokens": { "total": 5 } },
            "warnings": [],
        })),
    )
}

pub(super) async fn probe(Json(cases): Json<Vec<RewriteCase>>) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let directory =
        std::env::temp_dir().join(format!("alibi-release-rewrite-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&directory).await.map_err(io_error)?;
    let result = observe(executable, &directory, cases).await;
    _ = tokio::fs::remove_dir_all(&directory).await;
    result.map(Json)
}

async fn observe(
    executable: &str,
    directory: &Path,
    cases: Vec<RewriteCase>,
) -> AuthResult<Vec<Value>> {
    let mut observations = Vec::new();
    for (index, case) in cases.into_iter().enumerate() {
        let context = directory.join(format!("context-{index}.json"));
        let output = directory.join(format!("rewrites-{index}.json"));
        let actions = directory.join(format!("actions-{index}.txt"));
        tokio::fs::write(&context, serde_json::to_vec(&case.context)?)
            .await
            .map_err(io_error)?;
        tokio::fs::write(&actions, "").await.map_err(io_error)?;
        let gateway = Arc::new(Mutex::new(Gateway {
            replies: case.replies,
            ..Gateway::default()
        }));
        let routes = Router::new()
            .route("/v4/ai/language-model", post(generate))
            .with_state(gateway.clone());
        let server = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(io_error)?;
        let endpoint = format!("http://{}/v4/ai", server.local_addr().map_err(io_error)?);
        let task = tokio::spawn(async move { axum::serve(server, routes).await });
        let result = Command::new(executable)
            .args(["release", "rewrite", "--context"])
            .arg(&context)
            .arg("--output")
            .arg(&output)
            .env("GITHUB_WORKSPACE", directory)
            .env("GITHUB_OUTPUT", &actions)
            .env("AI_GATEWAY_API_KEY", "fixture-token")
            .env("AI_GATEWAY_BASE_URL", endpoint)
            .kill_on_drop(true)
            .output()
            .await;
        task.abort();
        let receipt = observe_artifact(result.map_err(io_error)?, &output, Some(&context)).await?;
        let Value::Object(mut receipt) = receipt else {
            return Err(AuthError::internal(
                "Invalid release rewrite artifact receipt",
            ));
        };
        if let Some(Value::String(diagnostic)) = receipt.get_mut("diagnostic") {
            *diagnostic = diagnostic.replace("<manifest>", "<context>");
        }
        let requests = std::mem::take(&mut gateway.lock().await.requests);
        _ = receipt.insert("requests".into(), requests.into());
        let actions = tokio::fs::read_to_string(actions).await.map_err(io_error)?;
        _ = receipt.insert("actions".into(), normalize_actions(&actions).into());
        observations.push(receipt.into());
    }
    Ok(observations)
}
