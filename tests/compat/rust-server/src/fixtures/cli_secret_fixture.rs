mod auto_changeset;
mod pinned_release_collection;
mod release_rewrite;

use crate::TestSchema;
use alibi::{Alibi, AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::Path as RoutePath,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::OnceCell;

static CLI: OnceCell<String> = OnceCell::const_new();

pub(crate) fn router() -> Router<Arc<Alibi<TestSchema>>> {
    Router::new()
        .route("/api/auth/__test/cli-secret", get(probe))
        .route("/api/auth/__test/cli-check", get(check_probe))
        .route(
            "/api/auth/__test/cli-config-check/{area}",
            get(config_check_probe),
        )
        .route(
            "/api/auth/__test/cli-project-commands/{area}",
            get(project_commands_probe),
        )
        .route(
            "/api/auth/__test/release-classification",
            post(release_classification),
        )
        .route(
            "/api/auth/__test/release-conventional-header",
            post(release_conventional_header),
        )
        .route("/api/auth/__test/release-render", post(release_render))
        .route(
            "/api/auth/__test/auto-changeset",
            post(auto_changeset::probe),
        )
        .route(
            "/api/auth/__test/release-rewrite",
            post(release_rewrite::probe),
        )
        .route("/api/auth/__test/release-history", get(release_history))
        .route(
            "/api/auth/__test/release-collection",
            get(release_collection),
        )
        .route(
            "/api/auth/__test/release-collection/pinned-history",
            get(pinned_release_collection::probe),
        )
        .route(
            "/api/auth/__test/release-collection/pinned-checks",
            get(pinned_release_collection::checks),
        )
        .route("/api/auth/__test/release-comment", post(release_comment))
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

pub(super) async fn cli_executable() -> AuthResult<&'static str> {
    CLI.get_or_try_init(build_cli).await.map(String::as_str)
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

async fn config_check_probe(RoutePath(area): RoutePath<String>) -> AuthResult<Json<Value>> {
    let path = std::env::temp_dir().join(format!("alibi-cli-config-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&path)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let result = observe_config_check(&path, &area).await;
    _ = tokio::fs::remove_dir_all(&path).await;
    result.map(Json)
}

async fn project_commands_probe(RoutePath(area): RoutePath<String>) -> AuthResult<Json<Value>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/cli-project-commands.mjs");
    let output = Command::new("node")
        .arg(script)
        .arg(executable)
        .arg(area)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(io_error)?;
    if output.status.code() == Some(2) {
        return Err(AuthError::bad_request("Unknown CLI project command area"));
    }
    if !output.status.success() {
        return Err(AuthError::internal(String::from_utf8_lossy(&output.stderr)));
    }
    let value = serde_json::from_slice(&output.stdout)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    Ok(Json(value))
}

async fn observe_config_check(path: &Path, area: &str) -> AuthResult<Value> {
    #[derive(Deserialize)]
    struct Project {
        name: String,
        args: Vec<String>,
    }

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/cli-schema-project.mjs");
    let setup = Command::new("node")
        .arg(script)
        .arg(path)
        .arg(area)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    if setup.status.code() == Some(2) {
        return Err(AuthError::bad_request("Unknown CLI config check area"));
    }
    if !setup.status.success() {
        return Err(AuthError::internal(String::from_utf8_lossy(&setup.stderr)));
    }
    let projects: Vec<Project> = serde_json::from_slice(&setup.stdout)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let executable = CLI.get_or_try_init(build_cli).await?;
    let mut observations = serde_json::Map::new();
    for project in projects {
        let output = Command::new(executable)
            .arg("check")
            .args(project.args)
            .current_dir(path)
            .env_remove("DATABASE_URL")
            .env("NO_COLOR", "1")
            .env("BETTER_AUTH_TELEMETRY", "false")
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        _ = observations.insert(
            project.name,
            json!({
                "code": output.status.code(),
                "stdout": String::from_utf8_lossy(&output.stdout),
                "stderr": String::from_utf8_lossy(&output.stderr)
                    .replace(path.to_string_lossy().as_ref(), "<workspace>"),
            }),
        );
    }
    Ok(Value::Object(observations))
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenderInput {
    manifest: Value,
    rewrites: Value,
    manifest_source: Option<String>,
    rewrites_source: Option<String>,
}

async fn release_render(Json(cases): Json<Vec<RenderInput>>) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let path = std::env::temp_dir().join(format!("alibi-release-render-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&path).await.map_err(io_error)?;
    let result = observe_release_render(executable, &path, cases).await;
    _ = tokio::fs::remove_dir_all(&path).await;
    result.map(Json)
}

async fn observe_release_render(
    executable: &str,
    directory: &Path,
    cases: Vec<RenderInput>,
) -> AuthResult<Vec<Value>> {
    let mut results = Vec::with_capacity(cases.len());
    for (index, input) in cases.into_iter().enumerate() {
        let manifest = directory.join(format!("manifest-{index}.json"));
        let rewrites = directory.join(format!("rewrites-{index}.json"));
        let output = directory.join(format!("release-{index}.md"));
        let manifest_source = match input.manifest_source {
            Some(source) => source.into_bytes(),
            None => serde_json::to_vec(&input.manifest)?,
        };
        tokio::fs::write(&manifest, manifest_source)
            .await
            .map_err(io_error)?;
        let rewrites_source = match input.rewrites_source {
            Some(source) => source.into_bytes(),
            None => serde_json::to_vec(&input.rewrites)?,
        };
        tokio::fs::write(&rewrites, rewrites_source)
            .await
            .map_err(io_error)?;
        let result = Command::new(executable)
            .args(["release", "render", "--manifest"])
            .arg(&manifest)
            .arg("--rewrites")
            .arg(&rewrites)
            .arg("--output")
            .arg(&output)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(io_error)?;
        results.push(observe_artifact(result, &output, Some(&manifest)).await?);
    }
    Ok(results)
}

async fn observe_artifact(
    result: Output,
    output: &Path,
    manifest: Option<&Path>,
) -> AuthResult<Value> {
    let body = match tokio::fs::read_to_string(output).await {
        Ok(body) => Some(body),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(io_error(error)),
    };
    let stderr = String::from_utf8_lossy(&result.stderr);
    let diagnostic = stderr.trim_end();
    let diagnostic = manifest.map_or_else(
        || diagnostic.to_owned(),
        |path| diagnostic.replace(path.to_string_lossy().as_ref(), "<manifest>"),
    );
    Ok(json!({
        "code": result.status.code(),
        "body": body,
        "stdout": String::from_utf8_lossy(&result.stdout)
            .replace(output.to_string_lossy().as_ref(), "<output>"),
        "diagnostic": diagnostic,
    }))
}

#[derive(Deserialize)]
struct CommentInput {
    version: String,
    head: String,
    text: String,
    #[serde(flatten)]
    operation: CommentOperation,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
enum CommentOperation {
    Wrap {
        source: Option<String>,
        #[serde(default, deserialize_with = "provided_json")]
        fallbacks: Option<Value>,
        #[serde(rename = "fallbacksSource")]
        fallbacks_source: Option<String>,
        merged: Option<bool>,
    },
    Extract,
}

fn provided_json<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(value).map(Some)
}

async fn release_comment(Json(cases): Json<Vec<CommentInput>>) -> AuthResult<Json<Vec<Value>>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let path = std::env::temp_dir().join(format!("alibi-release-comment-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&path).await.map_err(io_error)?;
    let result = observe_release_comment(executable, &path, cases).await;
    _ = tokio::fs::remove_dir_all(&path).await;
    result.map(Json)
}

async fn observe_release_comment(
    executable: &str,
    directory: &Path,
    cases: Vec<CommentInput>,
) -> AuthResult<Vec<Value>> {
    let mut results = Vec::with_capacity(cases.len());
    for (index, input) in cases.into_iter().enumerate() {
        let body = directory.join(format!("comment-{index}.md"));
        let output = directory.join(format!("notes-{index}.md"));
        tokio::fs::write(&body, input.text)
            .await
            .map_err(io_error)?;
        let mut command = Command::new(executable);
        command.args(["release", "comment"]);
        match input.operation {
            CommentOperation::Wrap {
                source,
                fallbacks,
                fallbacks_source,
                merged,
            } => {
                command.args(["wrap", "--body"]).arg(&body);
                if let Some(source) = source {
                    command.args(["--source", &source]);
                }
                if let Some(source) = fallbacks_source {
                    command.args(["--fallbacks", &source]);
                } else if let Some(fallbacks) = fallbacks {
                    command.args(["--fallbacks", &serde_json::to_string(&fallbacks)?]);
                }
                if merged == Some(true) {
                    command.arg("--merged");
                }
            }
            CommentOperation::Extract => {
                command.args(["extract", "--comment"]).arg(&body);
            }
        }
        let result = command
            .args([
                "--head",
                &input.head,
                "--version",
                &input.version,
                "--output",
            ])
            .arg(&output)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(io_error)?;
        results.push(observe_artifact(result, &output, None).await?);
    }
    Ok(results)
}

fn io_error(error: std::io::Error) -> AuthError {
    AuthError::internal(error.to_string())
}

async fn release_history() -> AuthResult<Json<Value>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let path = std::env::temp_dir().join(format!("alibi-release-history-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&path).await.map_err(io_error)?;
    let result = observe_release_history(executable, &path).await;
    _ = tokio::fs::remove_dir_all(&path).await;
    result.map(Json)
}

async fn observe_release_history(executable: &str, workspace: &Path) -> AuthResult<Value> {
    import_git_fixture(
        workspace,
        include_bytes!("../../../fixtures/release-history.fast-import"),
    )
    .await?;
    let cases: [(&str, &[&str]); 15] = [
        ("validVersion", &["validate", "--version", "1.8.0-beta.3"]),
        ("invalidVersion", &["validate", "--version", "1.8.0+build"]),
        ("consumed", &["check-changesets", "--branch", "main"]),
        ("pending", &["check-changesets", "--branch", "release"]),
        ("stateNull", &["check-changesets", "--branch", "state-null"]),
        (
            "stateEmpty",
            &["check-changesets", "--branch", "state-empty"],
        ),
        (
            "stateString",
            &["check-changesets", "--branch", "state-string"],
        ),
        (
            "stateMixed",
            &["check-changesets", "--branch", "state-mixed"],
        ),
        (
            "stateSyntax",
            &["check-changesets", "--branch", "state-syntax"],
        ),
        (
            "packageSyntax",
            &[
                "candidate",
                "--version",
                "1.7.30",
                "--branch",
                "package-syntax",
            ],
        ),
        (
            "candidate",
            &["candidate", "--version", "1.7.29", "--branch", "release"],
        ),
        (
            "published",
            &["candidate", "--version", "1.7.28", "--branch", "release"],
        ),
        (
            "beta",
            &["candidate", "--version", "1.8.0-beta.3", "--branch", "beta"],
        ),
        (
            "missing",
            &["candidate", "--version", "1.7.30", "--branch", "release"],
        ),
        (
            "missingTag",
            &["candidate", "--version", "1.0.0", "--branch", "release"],
        ),
    ];
    let mut results = serde_json::Map::new();
    for (name, args) in cases {
        let actions = workspace.join(format!("actions-output-{name}"));
        tokio::fs::write(&actions, "").await.map_err(io_error)?;
        let result = Command::new(executable)
            .arg("release")
            .args(args)
            .env("GITHUB_WORKSPACE", workspace)
            .env("GITHUB_OUTPUT", &actions)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(io_error)?;
        let actions = tokio::fs::read_to_string(actions).await.map_err(io_error)?;
        _ = results.insert(
            name.into(),
            json!({
                "code": result.status.code(),
                "stdout": String::from_utf8_lossy(&result.stdout),
                "diagnostic": String::from_utf8_lossy(&result.stderr).trim_end(),
                "actions": normalize_actions(&actions),
            }),
        );
    }
    Ok(Value::Object(results))
}

async fn import_git_fixture(workspace: &Path, history: &[u8]) -> AuthResult<()> {
    let init = Command::new("git")
        .args([
            "init",
            "--quiet",
            "--object-format=sha1",
            "--initial-branch=main",
        ])
        .current_dir(workspace)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(io_error)?;
    if !init.status.success() {
        return Err(AuthError::internal("Release fixture Git init failed"));
    }
    let mut import = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(workspace)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(io_error)?;
    let mut stdin = import
        .stdin
        .take()
        .ok_or_else(|| AuthError::internal("Missing Git import input"))?;
    stdin.write_all(history).await.map_err(io_error)?;
    drop(stdin);
    if !import
        .wait_with_output()
        .await
        .map_err(io_error)?
        .status
        .success()
    {
        return Err(AuthError::internal("Release fixture Git import failed"));
    }
    Ok(())
}

fn normalize_actions(actions: &str) -> String {
    use std::fmt::Write as _;
    let mut normalized = String::new();
    let mut delimiter = None;
    for line in actions.lines() {
        if let Some((name, marker)) = line.split_once("<<").filter(|(_, marker)| {
            marker
                .strip_prefix("ghadelimiter_")
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        }) {
            delimiter = Some(marker);
            _ = writeln!(normalized, "{name}<<<delimiter>");
        } else if delimiter == Some(line) {
            delimiter = None;
            normalized.push_str("<delimiter>\n");
        } else {
            _ = writeln!(normalized, "{line}");
        }
    }
    normalized
}

async fn release_collection() -> AuthResult<Json<Value>> {
    let executable = CLI.get_or_try_init(build_cli).await?;
    let workspace =
        std::env::temp_dir().join(format!("alibi-release-collection-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&workspace).await.map_err(io_error)?;
    let result = observe_release_collection(executable, &workspace).await;
    _ = tokio::fs::remove_dir_all(&workspace).await;
    result.map(Json)
}

async fn observe_release_collection(executable: &str, workspace: &Path) -> AuthResult<Value> {
    import_git_fixture(
        workspace,
        include_bytes!("../../../fixtures/release-collection.fast-import"),
    )
    .await?;
    let mut results = Vec::new();
    for (name, version, args, sha) in [
        (
            "stable",
            "1.7.29",
            ["--branch", "main", "--commit-ref", "stable"].as_slice(),
            Some("beta"),
        ),
        (
            "beta",
            "1.8.0-beta.2",
            ["--commit-ref", "beta", "--dry-run"].as_slice(),
            None,
        ),
        ("cherry", "1.7.30", [].as_slice(), Some("cherry")),
        (
            "empty",
            "1.7.31",
            ["--commit-ref", "empty"].as_slice(),
            None,
        ),
    ] {
        let actions = workspace.join(format!("actions-{name}"));
        tokio::fs::write(&actions, "").await.map_err(io_error)?;
        let mut command = Command::new(executable);
        command
            .args(["release", "collect", "--version", version])
            .args(args)
            .env("GITHUB_REPOSITORY", "better-auth/better-auth")
            .env("GITHUB_WORKSPACE", workspace)
            .env("GITHUB_OUTPUT", &actions)
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GITHUB_SHA");
        if let Some(sha) = sha {
            command.env("GITHUB_SHA", sha);
        }
        let result = command
            .kill_on_drop(true)
            .output()
            .await
            .map_err(io_error)?;
        let actions =
            normalize_actions(&tokio::fs::read_to_string(actions).await.map_err(io_error)?);
        let raw = workspace.join(format!(".release-notes-raw-{version}.md"));
        let manifest = workspace.join(format!(".release-notes-manifest-{version}.json"));
        let context = workspace.join(format!(".release-notes-context-{version}.json"));
        results.push(json!({
            "name": name,
            "code": result.status.code(),
            "stdout": String::from_utf8_lossy(&result.stdout),
            "diagnostic": String::from_utf8_lossy(&result.stderr).trim_end(),
            "markdown": read_collection_artifact(&raw).await?,
            "manifest": read_collection_artifact(&manifest).await?,
            "context": read_collection_artifact(&context).await?,
            "actions": actions,
        }));
    }
    Ok(Value::Array(results))
}

async fn read_collection_artifact(path: &Path) -> AuthResult<Option<String>> {
    match tokio::fs::read_to_string(path).await {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(error)),
    }
}
