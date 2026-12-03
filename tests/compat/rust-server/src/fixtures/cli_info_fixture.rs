use crate::TestSchema;
use alibi::{Alibi, AuthError, AuthResult};
use axum::{Json, Router, extract::Query, routing::get};
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use tokio::process::Command;

use super::cli_secret_fixture::cli_executable;

#[derive(Deserialize)]
struct InfoCase {
    case: String,
}

pub(crate) fn router() -> Router<Arc<Alibi<TestSchema>>> {
    Router::new().route("/api/auth/__test/cli-info", get(probe))
}

async fn probe(Query(query): Query<InfoCase>) -> AuthResult<Json<Value>> {
    let executable = cli_executable().await?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/cli-info.mjs");
    let output = Command::new("node")
        .arg(script)
        .arg(executable)
        .arg(query.case)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    if !output.status.success() {
        return Err(AuthError::internal(String::from_utf8_lossy(&output.stderr)));
    }
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    if value.is_null() {
        return Err(AuthError::not_found("Unknown CLI info case"));
    }
    Ok(Json(value))
}
