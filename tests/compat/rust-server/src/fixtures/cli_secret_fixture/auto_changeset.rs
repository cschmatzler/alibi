use super::{CLI, build_cli, io_error, normalize_actions};
use alibi::AuthResult;
use axum::{
    Json, Router,
    extract::{OriginalUri, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use tokio::{process::Command, sync::Mutex};

const PULL: &str = "/repos/owner/project/pulls/42";
const FILES: &str = "/repos/owner/project/pulls/42/files";
const MODEL: &str = "/v4/ai/language-model";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Case {
    pull: Value,
    files: Vec<Value>,
    second_page: Option<Vec<Value>>,
    #[serde(default)]
    force: bool,
    number: Option<String>,
    #[serde(default)]
    without_gateway: bool,
    gateway_description: Option<String>,
}

struct Fixture {
    case: Case,
    endpoint: String,
    requests: Mutex<Vec<Value>>,
}

async fn github(
    State(fixture): State<Arc<Fixture>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let path = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |value| value.as_str());
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    fixture.requests.lock().await.push(json!({
        "path": path,
        "authenticated": matches!(authorization, Some("Bearer fixture-github" | "token fixture-github")),
    }));
    if uri.path() == PULL {
        return if fixture.case.pull.is_null() {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "Not Found" })),
            )
                .into_response()
        } else {
            Json(fixture.case.pull.clone()).into_response()
        };
    }
    if let Some(page) = &fixture.case.second_page {
        if uri
            .query()
            .is_some_and(|query| query.split('&').any(|entry| entry == "page=2"))
        {
            return Json(page.clone()).into_response();
        }
        if let Ok(link) = HeaderValue::from_str(&format!(
            "<{}{FILES}?page=2&per_page=100>; rel=\"next\"",
            fixture.endpoint
        )) {
            return ([("link", link)], Json(fixture.case.files.clone())).into_response();
        }
    }
    Json(fixture.case.files.clone()).into_response()
}

async fn gateway(
    State(fixture): State<Arc<Fixture>>,
    headers: HeaderMap,
    Json(mut request): Json<Value>,
) -> Json<Value> {
    if let Some(headers) = request.get_mut("headers").and_then(Value::as_object_mut) {
        _ = headers.remove("user-agent");
    }
    let authenticated = headers
        .get("authorization")
        .is_some_and(|value| value == "Bearer fixture-ai");
    fixture
        .requests
        .lock()
        .await
        .push(json!({ "path": MODEL, "authenticated": authenticated, "request": request }));
    let text = json!({ "description": fixture.case.gateway_description }).to_string();
    Json(json!({
        "content": [{ "type": "text", "text": text }],
        "finishReason": { "unified": "stop", "raw": "stop" },
        "usage": { "inputTokens": { "total": 3 }, "outputTokens": { "total": 5 } },
        "warnings": [],
    }))
}

pub(super) async fn probe(Json(cases): Json<Vec<Case>>) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let directory =
        std::env::temp_dir().join(format!("alibi-auto-changeset-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&directory).await.map_err(io_error)?;
    let result = observe(executable, &directory, cases).await;
    _ = tokio::fs::remove_dir_all(&directory).await;
    result.map(Json)
}

async fn observe(executable: &str, directory: &Path, cases: Vec<Case>) -> AuthResult<Vec<Value>> {
    let mut observations = Vec::new();
    for (index, case) in cases.into_iter().enumerate() {
        let output = directory.join(format!("actions-{index}.txt"));
        tokio::fs::write(&output, "").await.map_err(io_error)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(io_error)?;
        let endpoint = format!("http://{}", listener.local_addr().map_err(io_error)?);
        let fixture = Arc::new(Fixture {
            case,
            endpoint,
            requests: Mutex::default(),
        });
        let router = Router::new()
            .route(PULL, get(github))
            .route(FILES, get(github))
            .route(MODEL, post(gateway))
            .with_state(fixture.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let mut command = Command::new(executable);
        command
            .args(["release", "auto-changeset"])
            .current_dir(directory)
            .env("NODE_ENV", "production")
            .env("GITHUB_REPOSITORY", "owner/project")
            .env("GH_TOKEN", "fixture-github")
            .env("GITHUB_OUTPUT", &output)
            .env("GITHUB_API_URL", &fixture.endpoint)
            .env("AI_GATEWAY_BASE_URL", format!("{}/v4/ai", fixture.endpoint))
            .env("PR_NUMBER", fixture.case.number.as_deref().unwrap_or("42"))
            .env("FORCE", if fixture.case.force { "true" } else { "" })
            .env_remove("AI_GATEWAY_API_KEY")
            .env_remove("VERCEL_OIDC_TOKEN")
            .kill_on_drop(true);
        if !fixture.case.without_gateway {
            command.env("AI_GATEWAY_API_KEY", "fixture-ai");
        }
        let result = command.output().await;
        server.abort();
        let result = result.map_err(io_error)?;
        let actions = tokio::fs::read_to_string(output).await.map_err(io_error)?;
        let mut requests = std::mem::take(&mut *fixture.requests.lock().await);
        requests.sort_by(|left, right| {
            left.get("path")
                .and_then(Value::as_str)
                .cmp(&right.get("path").and_then(Value::as_str))
        });
        let stderr = String::from_utf8_lossy(&result.stderr);
        observations.push(json!({
            "code": result.status.code(),
            "stdout": String::from_utf8_lossy(&result.stdout),
            "diagnostic": normalize_elapsed(stderr.trim_end()),
            "actions": normalize_actions(&actions),
            "requests": requests,
        }));
    }
    Ok(observations)
}

fn normalize_elapsed(diagnostic: &str) -> String {
    diagnostic
        .lines()
        .map(|line| {
            let Some((message, duration)) = line.rsplit_once(" with id UNKNOWN in ") else {
                return line.to_owned();
            };
            if line.starts_with("GET /repos/")
                && duration.strip_suffix("ms").is_some_and(|value| {
                    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                return format!("{message} with id UNKNOWN in <time>");
            }
            line.to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}
