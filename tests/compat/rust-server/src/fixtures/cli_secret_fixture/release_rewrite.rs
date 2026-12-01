use super::{CLI, build_cli, io_error, normalize_actions, observe_artifact};
use alibi::{AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use tokio::{process::Command, sync::Mutex};

const OIDC_TOKEN: &str = "e30.eyJleHAiOjQxMDI0NDQ4MDB9.signature";
const EXPIRED_OIDC_TOKEN: &str = "e30.eyJleHAiOiIxIn0.signature";

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Credentials {
    #[default]
    ApiKey,
    Both,
    Oidc,
    None,
    ExpiredOidc,
    MalformedOidc,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OidcCache {
    Valid,
    Expired,
    Invalid,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ActionsFile {
    Relative,
    Missing,
}

#[derive(Deserialize)]
pub(super) struct RewriteCase {
    context: Value,
    replies: VecDeque<Value>,
    #[serde(default)]
    credentials: Credentials,
    #[serde(rename = "actionsFile")]
    actions_file: Option<ActionsFile>,
    #[serde(rename = "oidcCache")]
    oidc_cache: Option<OidcCache>,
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
) -> Response {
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
        "authenticated": header("authorization") == Some("Bearer fixture-token")
            || header("authorization").and_then(|value| value.strip_prefix("Bearer ")) == Some(OIDC_TOKEN),
    }));
    let Some(reply) = gateway.replies.pop_front() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Unexpected Gateway call" } })),
        )
            .into_response();
    };
    if let Some(http) = reply.get("http") {
        let status = http
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|code| u16::try_from(code).ok())
            .and_then(|code| StatusCode::from_u16(code).ok())
            .unwrap_or(StatusCode::BAD_REQUEST);
        let headers: HeaderMap = http
            .get("headers")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| {
                Some((
                    HeaderName::from_bytes(name.as_bytes()).ok()?,
                    HeaderValue::from_str(value.as_str()?).ok()?,
                ))
            })
            .collect();
        return (
            status,
            headers,
            Json(http.get("body").cloned().unwrap_or_default()),
        )
            .into_response();
    }
    let text = reply
        .get("text")
        .and_then(Value::as_str)
        .map_or_else(|| reply.to_string(), str::to_owned);
    (
        StatusCode::OK,
        Json(json!({
            "content": [{ "type": "text", "text": text }],
            "finishReason": { "unified": "stop", "raw": "stop" },
            "usage": { "inputTokens": { "total": 3 }, "outputTokens": { "total": 5 } },
            "warnings": [],
        })),
    )
        .into_response()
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
    let workspace = directory.join("workspace");
    tokio::fs::create_dir(&workspace).await.map_err(io_error)?;
    for (index, case) in cases.into_iter().enumerate() {
        let context = directory.join(format!("context-{index}.json"));
        let output = directory.join(format!("rewrites-{index}.json"));
        let actions_name = format!("actions-{index}.txt");
        let actions = directory.join(&actions_name);
        tokio::fs::write(&context, serde_json::to_vec(&case.context)?)
            .await
            .map_err(io_error)?;
        if !matches!(case.actions_file, Some(ActionsFile::Missing)) {
            tokio::fs::write(&actions, "").await.map_err(io_error)?;
        }
        let data = directory.join(format!("data-{index}"));
        let cwd = if let Some(cache) = case.oidc_cache {
            write_oidc_cache(directory, index, &data, cache).await?
        } else {
            directory.to_owned()
        };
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
        let mut command = Command::new(executable);
        command
            .args(["release", "rewrite", "--context"])
            .arg(&context)
            .arg("--output")
            .arg(&output)
            .current_dir(cwd)
            .env("GITHUB_WORKSPACE", &workspace)
            .env(
                "GITHUB_OUTPUT",
                case.actions_file.as_ref().map_or_else(
                    || actions.as_os_str(),
                    |_| std::ffi::OsStr::new(&actions_name),
                ),
            )
            .env("AI_GATEWAY_BASE_URL", endpoint)
            .env("NODE_ENV", "production")
            .env("XDG_DATA_HOME", data)
            .env_remove("AI_GATEWAY_API_KEY")
            .env_remove("VERCEL_OIDC_TOKEN")
            .kill_on_drop(true);
        if matches!(case.credentials, Credentials::ApiKey | Credentials::Both) {
            command.env("AI_GATEWAY_API_KEY", "fixture-token");
        }
        let token = match case.credentials {
            Credentials::Oidc | Credentials::Both => Some(OIDC_TOKEN),
            Credentials::ExpiredOidc => Some(EXPIRED_OIDC_TOKEN),
            Credentials::MalformedOidc => Some("malformed"),
            Credentials::ApiKey | Credentials::None => None,
        };
        if let Some(token) = token {
            command.env("VERCEL_OIDC_TOKEN", token);
        }
        let result = command.output().await;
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
        let actions = match tokio::fs::read_to_string(actions).await {
            Ok(actions) => Value::String(normalize_actions(&actions)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Null,
            Err(error) => return Err(io_error(error)),
        };
        _ = receipt.insert("actions".into(), actions);
        observations.push(receipt.into());
    }
    Ok(observations)
}

async fn write_oidc_cache(
    directory: &Path,
    index: usize,
    data: &Path,
    cache: OidcCache,
) -> AuthResult<std::path::PathBuf> {
    let project = directory.join(format!("project-{index}"));
    let configuration = project.join(".vercel");
    let cwd = project.join("nested");
    let tokens = data.join("com.vercel.token");
    for path in [&configuration, &cwd, &tokens] {
        tokio::fs::create_dir_all(path).await.map_err(io_error)?;
    }
    let token = match cache {
        OidcCache::Valid => json!(OIDC_TOKEN),
        OidcCache::Expired => json!(EXPIRED_OIDC_TOKEN),
        OidcCache::Invalid => json!({}),
    };
    tokio::fs::write(
        configuration.join("project.json"),
        r#"{"projectId":"prj_fixture"}"#,
    )
    .await
    .map_err(io_error)?;
    tokio::fs::write(
        tokens.join("prj_fixture.json"),
        json!({ "token": token }).to_string(),
    )
    .await
    .map_err(io_error)?;
    Ok(cwd)
}
