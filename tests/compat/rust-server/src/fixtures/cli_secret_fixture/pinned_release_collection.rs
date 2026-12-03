use super::{cli_executable, import_git_fixture, io_error, normalize_actions};
use alibi::{AuthError, AuthResult};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, path::Path};
use tokio::{fs, process::Command};

const HISTORY: &[u8] = include_bytes!("../../../../fixtures/pinned-release-collection.fast-import");
const CASES: &str = include_str!("../../../../fixtures/pinned-release-collection.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseOptions {
    #[serde(default)]
    stale_release_tag: bool,
}

pub(super) async fn checks() -> AuthResult<Json<Value>> {
    let executable = cli_executable().await?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/pinned-release-collection-checks.mjs");
    let output = Command::new("node")
        .arg(script)
        .arg(executable)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(io_error)?;
    if !output.status.success() {
        return Err(AuthError::internal(String::from_utf8_lossy(&output.stderr)));
    }
    let receipt = serde_json::from_slice(&output.stdout)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    Ok(Json(receipt))
}

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let executable = cli_executable().await?;
    let directory =
        std::env::temp_dir().join(format!("alibi-pinned-release-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).await.map_err(io_error)?;
    let result = observe(executable, &directory).await;
    _ = fs::remove_dir_all(&directory).await;
    result.map(Json)
}

async fn observe(executable: &str, directory: &Path) -> AuthResult<Value> {
    let history = directory.join("pinned-history");
    fs::create_dir(&history).await.map_err(io_error)?;
    import_git_fixture(&history, HISTORY).await?;
    let cases: BTreeMap<String, CaseOptions> =
        serde_json::from_str(CASES).map_err(|error| AuthError::internal(error.to_string()))?;
    let mut collection = Map::new();
    for (name, options) in cases {
        git(
            directory,
            &[
                "clone",
                "--quiet",
                "--shared",
                "--single-branch",
                "--no-tags",
                "--branch",
                &name,
                "pinned-history",
                &name,
            ],
        )
        .await?;
        let workspace = directory.join(&name);
        let first = git(&workspace, &["rev-list", "--max-parents=0", "HEAD"]).await?;
        git(&workspace, &["tag", "v1.0.0", &first]).await?;
        if options.stale_release_tag {
            git(&workspace, &["tag", "v2.0.0", &first]).await?;
        }
        let commit_ref = git(&workspace, &["rev-parse", "HEAD"]).await?;
        let result = run(
            executable,
            &workspace,
            &[
                "collect",
                "--version",
                "2.0.0",
                "--branch",
                "HEAD",
                "--commit-ref",
                &commit_ref,
                "--dry-run",
            ],
            None,
            Some(&commit_ref),
        )
        .await?;
        collection.insert(name, json!({ "commitRef": commit_ref, "command": result }));
    }

    let workspace = directory.join("follow-up");
    let commit_ref = git(&workspace, &["rev-parse", "HEAD"]).await?;
    let args = ["candidate", "--version", "2.0.0", "--branch", &commit_ref];
    let actions = directory.join("candidate-output");
    let before = run(executable, &workspace, &args, Some(&actions), None).await?;
    git(&workspace, &["tag", "v2.0.0", &commit_ref]).await?;
    let after = run(executable, &workspace, &args, Some(&actions), None).await?;
    Ok(json!({ "collection": collection, "candidate": { "before": before, "after": after } }))
}

async fn git(workspace: &Path, args: &[&str]) -> AuthResult<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(workspace)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(io_error)?;
    if !output.status.success() {
        return Err(AuthError::internal(format!(
            "Release fixture Git command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim_end(),
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

async fn run(
    executable: &str,
    workspace: &Path,
    args: &[&str],
    actions: Option<&Path>,
    sha: Option<&str>,
) -> AuthResult<Value> {
    let mut command = Command::new(executable);
    command
        .arg("release")
        .args(args)
        .current_dir(workspace)
        .env("NO_COLOR", "1")
        .env("GITHUB_REPOSITORY", "better-auth/better-auth")
        .env("GITHUB_WORKSPACE", workspace)
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GITHUB_SHA")
        .env_remove("GITHUB_OUTPUT")
        .kill_on_drop(true);
    if let Some(sha) = sha {
        command.env("GITHUB_SHA", sha);
    }
    if let Some(path) = actions {
        fs::write(path, "").await.map_err(io_error)?;
        command.env("GITHUB_OUTPUT", path);
    }
    let output = command.output().await.map_err(io_error)?;
    let mut receipt = json!({
        "status": output.status.code(),
        "stdout": String::from_utf8_lossy(&output.stdout),
        "stderr": String::from_utf8_lossy(&output.stderr).trim_end(),
    });
    if let Some(path) = actions {
        let output = fs::read_to_string(path).await.map_err(io_error)?;
        receipt["actionsOutput"] = json!(normalize_actions(&output));
    }
    Ok(receipt)
}
