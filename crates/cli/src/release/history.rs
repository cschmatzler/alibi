use super::parse_semver;
use alibi_core::utils::javascript::trim;
use semver::Version;
use serde_json::Value;
use std::collections::HashSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PRE_RELEASE_STATE: &str = ".changeset/pre.json";
const PACKAGE_MANIFEST: &str = "packages/better-auth/package.json";

struct Git {
    directory: PathBuf,
}

impl Git {
    fn new(reference: &str) -> Result<Self, String> {
        if reference.is_empty() || reference.starts_with('-') {
            return Err("A Git branch or commit is required".into());
        }
        let directory = std::env::var_os("GITHUB_WORKSPACE")
            .map_or_else(std::env::current_dir, |directory| Ok(directory.into()))
            .map_err(|error| error.to_string())?;
        Ok(Self { directory })
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new("git");
        _ = command.args(arguments).current_dir(&self.directory);
        command
    }

    fn run(&self, arguments: &[&str]) -> Result<String, String> {
        let output = self
            .command(arguments)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Command failed: git {}\n{}",
                arguments.join(" "),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn succeeds(&self, arguments: &[&str]) -> Result<bool, String> {
        self.command(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .map_err(|error| error.to_string())
    }

    fn read_file(&self, reference: &str, path: &str) -> Result<Option<String>, String> {
        let location = format!("{reference}:{path}");
        if self.succeeds(&["cat-file", "-e", &location])? {
            self.run(&["show", &location]).map(Some)
        } else {
            Ok(None)
        }
    }
}

fn prerelease_changesets(content: &str, reference: &str) -> Result<HashSet<String>, String> {
    let invalid =
        |message: String| format!("Invalid changeset pre-release state at {reference}\n{message}");
    let state: Value = serde_json::from_str(content).map_err(|error| invalid(error.to_string()))?;
    let diagnostic = |expected: &str, received: Option<&Value>, path: &str| {
        let kind = match received {
            None => "undefined",
            Some(Value::Null) => "null",
            Some(Value::Bool(_)) => "boolean",
            Some(Value::Number(_)) => "number",
            Some(Value::String(_)) => "string",
            Some(Value::Array(_)) => "array",
            Some(Value::Object(_)) => "object",
        };
        let mut message = format!("✖ Invalid input: expected {expected}, received {kind}");
        if !path.is_empty() {
            message.push_str("\n  → at ");
            message.push_str(path);
        }
        message
    };
    let object = state
        .as_object()
        .ok_or_else(|| invalid(diagnostic("object", Some(&state), "")))?;
    let changesets = object.get("changesets");
    let rows = changesets
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(diagnostic("array", changesets, "changesets")))?;
    let mut consumed = HashSet::new();
    let mut issues = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if let Some(id) = row.as_str() {
            _ = consumed.insert(id.to_owned());
        } else {
            issues.push(diagnostic(
                "string",
                Some(row),
                &format!("changesets[{index}]"),
            ));
        }
    }
    if issues.is_empty() {
        Ok(consumed)
    } else {
        Err(invalid(issues.join("\n")))
    }
}

pub(super) fn check_changesets(reference: &str) -> Result<(), String> {
    let git = Git::new(reference)?;
    let files = git.run(&["ls-tree", "-r", "--name-only", reference, ".changeset/"])?;
    let mut pending = Vec::new();
    let state = git.read_file(reference, PRE_RELEASE_STATE)?;
    let consumed = state
        .as_deref()
        .map(|content| prerelease_changesets(content, reference))
        .transpose()?;
    for path in files.lines().map(trim) {
        let id = path.strip_prefix(".changeset/").unwrap_or(path);
        let id = id.strip_suffix(".md").unwrap_or(id);
        if id.is_empty()
            || matches!(id, "README" | "config")
            || !id
                .bytes()
                .all(|byte| matches!(byte, b'_' | b'-') || byte.is_ascii_alphanumeric())
            || consumed.as_ref().is_some_and(|state| state.contains(id))
        {
            continue;
        }
        pending.push(id);
    }
    if pending.is_empty() {
        return Ok(());
    }
    pending.sort_unstable();
    Err(format!(
        "Release contains unconsumed changesets:\n{}",
        pending.join("\n")
    ))
}

pub(super) fn candidate(version: &Version, reference: &str) -> Result<(), String> {
    let git = Git::new(reference)?;
    let commit = if git.succeeds(&["rev-parse", "--verify", &format!("v{version}^{{commit}}")])? {
        None
    } else {
        let previous = previous_tag(&git, version, reference)?;
        version_commit(&git, &previous, version, reference)?
    };
    set_output("release", if commit.is_some() { "true" } else { "false" })?;
    set_output("version", &version.to_string())?;
    if let Some(commit) = commit {
        set_output("version_commit", &commit)?;
    }
    Ok(())
}

fn previous_tag(git: &Git, current: &Version, reference: &str) -> Result<String, String> {
    let raw = git.run(&["tag", "--sort=-version:refname", "--list", "v*"])?;
    let tags: Vec<_> = raw
        .lines()
        .filter_map(|tag| {
            let value = tag.strip_prefix('v')?;
            let version = parse_semver(value.strip_prefix('v').unwrap_or(value))?;
            version
                .cmp_precedence(current)
                .is_lt()
                .then_some((tag, version))
        })
        .collect();
    let same_series =
        |version: &Version| version.major == current.major && version.minor == current.minor;
    if !current.pre.is_empty() {
        for (tag, version) in &tags {
            if same_series(version)
                && version.patch == current.patch
                && !version.pre.is_empty()
                && git.succeeds(&["merge-base", "--is-ancestor", tag, reference])?
            {
                return Ok((*tag).into());
            }
        }
        for (tag, version) in &tags {
            if version.pre.is_empty()
                && git.succeeds(&["merge-base", "--is-ancestor", tag, reference])?
            {
                return Ok((*tag).into());
            }
        }
    }
    tags.into_iter()
        .filter(|(_, version)| version.pre.is_empty())
        .min_by_key(|(_, version)| !same_series(version))
        .map(|(tag, _)| tag.to_owned())
        .ok_or_else(|| "No previous stable tag found".into())
}

fn version_commit(
    git: &Git,
    previous: &str,
    version: &Version,
    reference: &str,
) -> Result<Option<String>, String> {
    let commits = git.run(&[
        "rev-list",
        &format!("{previous}..{reference}"),
        "--",
        PACKAGE_MANIFEST,
    ])?;
    let version = version.to_string();
    for commit in commits.lines() {
        if package_version(git, commit)?.as_deref() != Some(version.as_str()) {
            continue;
        }
        let parents = git.run(&["rev-list", "--parents", "-n", "1", commit])?;
        for parent in parents.split_ascii_whitespace().skip(1) {
            if package_version(git, parent)?.as_deref() != Some(version.as_str()) {
                return Ok(Some(commit.to_owned()));
            }
        }
    }
    Ok(None)
}

fn package_version(git: &Git, reference: &str) -> Result<Option<String>, String> {
    let Some(content) = git.read_file(reference, PACKAGE_MANIFEST)? else {
        return Ok(None);
    };
    let json: Value = serde_json::from_str(&content).map_err(|error| error.to_string())?;
    Ok(json
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned))
}

fn set_output(name: &str, value: &str) -> Result<(), String> {
    if let Some(path) = std::env::var_os("GITHUB_OUTPUT").filter(|path| !path.is_empty()) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| {
                format!(
                    "Could not open GitHub Actions output file {}: {error}",
                    PathBuf::from(path).display()
                )
            })?;
        let delimiter = format!("ghadelimiter_{}", uuid::Uuid::new_v4());
        let newline = if cfg!(windows) { "\r\n" } else { "\n" };
        write!(
            file,
            "{name}<<{delimiter}{newline}{value}{newline}{delimiter}{newline}"
        )
        .map_err(|error| error.to_string())?;
    }
    println!(
        "Set output {name} ({} characters)",
        value.encode_utf16().count()
    );
    Ok(())
}
