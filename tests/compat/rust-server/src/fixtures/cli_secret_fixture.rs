use crate::TestSchema;
use alibi::{Alibi, AuthError, AuthResult};
use axum::{
    Json, Router,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::OnceCell;

static CLI: OnceCell<String> = OnceCell::const_new();

pub(crate) fn router() -> Router<Arc<Alibi<TestSchema>>> {
    Router::new()
        .route("/api/auth/__test/cli-secret", get(probe))
        .route("/api/auth/__test/cli-check", get(check_probe))
        .route(
            "/api/auth/__test/release-classification",
            post(release_classification),
        )
        .route(
            "/api/auth/__test/release-conventional-header",
            post(release_conventional_header),
        )
}

async fn build_cli() -> AuthResult<String> {
    let output = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--package",
            "alibi-cli",
            "--message-format=json",
        ])
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    if !output.status.success() {
        return Err(AuthError::internal("Alibi CLI build failed"));
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|message| {
            (message["reason"] == "compiler-artifact" && message["target"]["name"] == "alibi")
                .then(|| message["executable"].as_str().map(str::to_owned))
                .flatten()
        })
        .ok_or_else(|| AuthError::internal("Alibi CLI build produced no executable"))
}

async fn probe() -> AuthResult<Json<Value>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let mut samples = Vec::new();
    for _ in 0..2 {
        let output = Command::new(&executable)
            .arg("secret")
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if !output.status.success() {
            return Err(AuthError::internal("Alibi secret command failed"));
        }
        samples.push(output);
    }
    Ok(Json(json!({
        "formatted": samples.iter().all(|sample| {
            sample.stdout.strip_prefix(b"BETTER_AUTH_SECRET=").and_then(|value| value.strip_suffix(b"\n")).is_some_and(|value| {
                value.len() == 64 && value.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
        }),
        "hint": samples.iter().all(|sample| sample.stderr == b"Add the following to your .env file:\n"),
        "unique": samples[0].stdout != samples[1].stdout,
    })))
}

async fn check_probe() -> AuthResult<Json<Value>> {
    let path = std::env::temp_dir().join(format!("alibi-cli-check-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&path)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let result = observe_schema_check(&path).await;
    _ = tokio::fs::remove_dir_all(&path).await;
    result.map(Json)
}

async fn observe_schema_check(path: &Path) -> AuthResult<Value> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let file = path.join("db.sqlite");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&file)
        .create_if_missing(true);
    let database = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let schema = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../crates/schema-registry/schema/sqlite.sql"
    ));
    sqlx::raw_sql(schema)
        .execute(&database)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let run = async |cwd: &Path, subcommand: bool| -> AuthResult<Value> {
        let mut command = Command::new(executable);
        command.arg("check");
        if subcommand {
            command.arg("schema");
        }
        let output = command
            .current_dir(path)
            .arg("--cwd")
            .arg(cwd)
            .env("DATABASE_URL", "sqlite:db.sqlite")
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        Ok(json!({
            "code": output.status.code(),
            "stdout": String::from_utf8_lossy(&output.stdout),
            "stderr": String::from_utf8_lossy(&output.stderr)
                .replace(path.to_string_lossy().as_ref(), "<workspace>"),
        }))
    };
    let missing = run(&path.join("missing"), false).await?;
    let non_directory = run(&file, false).await?;
    let non_directory_parent = run(&file.join("child"), false).await?;
    let lexical_parent = run(&path.join("missing").join(".."), false).await?;
    let empty_cwd = run(Path::new(""), false).await?;
    let valid = run(path, false).await?;
    let subcommand = run(path, true).await?;
    sqlx::query("ALTER TABLE user DROP COLUMN image")
        .execute(&database)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let drift = run(path, false).await?;
    Ok(
        json!({ "missing": missing, "nonDirectory": non_directory, "nonDirectoryParent": non_directory_parent, "lexicalParent": lexical_parent, "emptyCwd": empty_cwd, "valid": valid, "subcommand": subcommand, "drift": drift }),
    )
}

#[derive(Deserialize)]
struct Change {
    #[serde(rename = "type")]
    kind: String,
    scope: Option<String>,
    branch: Option<String>,
    #[serde(default)]
    breaking: bool,
    #[serde(default)]
    files: Vec<String>,
}

async fn release_classification(Json(changes): Json<Vec<Change>>) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let mut classified = Vec::with_capacity(changes.len());
    for change in changes {
        let mut command = Command::new(executable);
        command.args(["release", "classify"]);
        command.arg(format!("--type={}", change.kind));
        if let Some(scope) = change.scope {
            command.arg(format!("--scope={scope}"));
        }
        if let Some(branch) = change.branch {
            command.arg(format!("--branch={branch}"));
        }
        if change.breaking {
            command.arg("--breaking");
        }
        command.args(change.files.iter().map(|file| format!("--file={file}")));
        let output = command
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if !output.status.success() {
            return Err(AuthError::internal(
                "Alibi release classification command failed",
            ));
        }
        classified.push(
            serde_json::from_slice(&output.stdout)
                .map_err(|error| AuthError::internal(error.to_string()))?,
        );
    }
    Ok(Json(classified))
}

async fn release_conventional_header(
    Json(messages): Json<Vec<String>>,
) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let mut parsed = Vec::with_capacity(messages.len());
    for message in messages {
        let output = Command::new(executable)
            .args(["release", "parse-header", &message])
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if output.status.success() {
            parsed.push(serde_json::from_slice(&output.stdout)?);
        } else if output.status.code() == Some(1) {
            let error = String::from_utf8_lossy(&output.stderr);
            parsed.push(json!({ "error": error.trim_end() }));
        } else {
            return Err(AuthError::internal("Alibi release header command failed"));
        }
    }
    Ok(Json(parsed))
}
