mod changeset;
mod collect;
mod gateway;
mod github;
mod header;
mod history;
mod notes;
mod schema_error;

use clap::{Args, Subcommand};
use semver::Version;
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;

const DOMAIN_ORDER: &[&str] = &[
    "core",
    "database",
    "oauth",
    "credentials",
    "identity",
    "organization",
    "security",
    "enterprise",
    "payments",
    "platform",
    "devtools",
];
const FILTERED_DOMAINS: &[&str] = &["docs", "devops"];
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Classify a conventional change for versioning and release notes.
    Classify(ClassifyArgs),
    /// Parse a commit header and detect breaking-change notes.
    ParseHeader {
        #[arg(allow_hyphen_values = true)]
        message: String,
    },
    /// Validate a strict release version.
    Validate {
        #[arg(long)]
        version: String,
    },
    /// Check a Git ref for unconsumed changesets.
    CheckChangesets {
        #[arg(long)]
        branch: String,
    },
    /// Find the untagged commit that first introduced a release version.
    Candidate {
        #[arg(long)]
        version: String,
        #[arg(long)]
        branch: String,
    },
    /// Recommend a changeset for a GitHub pull request.
    AutoChangeset,
    /// Collect raw release notes, a manifest and a rewrite context from Git history.
    Collect(collect::Args),
    /// Generate and review release-note rewrites with AI Gateway.
    Rewrite {
        #[arg(long)]
        context: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Render release notes from a manifest and an optional set of reviewed rewrites.
    Render {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        rewrites: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Prepare or read a release review comment on disk.
    Comment {
        #[command(subcommand)]
        command: notes::comment::Command,
    },
}

#[derive(Args)]
pub(crate) struct ClassifyArgs {
    #[arg(long = "type")]
    kind: String,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    breaking: bool,
    #[arg(long, default_value = "")]
    branch: String,
    #[arg(long = "file")]
    files: Vec<String>,
}

pub(crate) fn run(command: Command) -> Result<(), String> {
    let output = match command {
        Command::Classify(args) => classify(args),
        Command::ParseHeader { message } => {
            serde_json::to_value(header::parse(&message)?).map_err(|error| error.to_string())?
        }
        Command::Validate { version } => return release_version(&version).map(|_| ()),
        Command::CheckChangesets { branch } => return history::check_changesets(&branch),
        Command::Candidate { version, branch } => {
            return history::candidate(&release_version(&version)?, &branch);
        }
        Command::AutoChangeset => return changeset::run(),
        Command::Collect(args) => return collect::run(args),
        Command::Rewrite { context, output } => return notes::rewrite::run(&context, &output),
        Command::Render {
            manifest,
            rewrites,
            output,
        } => return notes::run(&manifest, &rewrites, &output),
        Command::Comment { command } => return notes::comment::run(command),
    };
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output).map_err(|error| error.to_string())?;
    writeln!(stdout).map_err(|error| error.to_string())
}

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn parse_json(content: &str) -> Result<serde_json::Value, String> {
    use alibi_core::utils::json::{javascript_json_diagnostic, project_json_depth};

    match serde_json::from_str(content) {
        Ok(value) => Ok(value),
        Err(error) if error.to_string().starts_with("recursion limit exceeded") => {
            // Release schemas consume shallow values. Scan the entire document for Node's
            // diagnostics and retain every level the schemas can inspect.
            let projected = project_json_depth(content, 126)
                .map_err(|diagnostic| format!("SyntaxError: {diagnostic}"))?;
            serde_json::from_str(projected.as_ref()).map_err(|error| error.to_string())
        }
        Err(error) => Err(javascript_json_diagnostic(content).map_or_else(
            || error.to_string(),
            |message| format!("SyntaxError: {message}"),
        )),
    }
}

fn parse_semver(value: &str) -> Option<Version> {
    let version = Version::parse(value).ok()?;
    (value.len() <= 256
        && [version.major, version.minor, version.patch]
            .into_iter()
            .all(|part| part <= MAX_SAFE_INTEGER))
    .then_some(version)
}

fn strict_version(value: &str) -> Option<Version> {
    parse_semver(value).filter(|version| version.build.is_empty())
}

fn release_version(value: &str) -> Result<Version, String> {
    strict_version(value)
        .ok_or_else(|| "Invalid version\n✖ must be a strict semantic version".into())
}

fn classify(args: ClassifyArgs) -> serde_json::Value {
    let domain = resolve_domain(args.scope.as_deref(), &args.files);
    json!({
        "domain": domain,
        "package": resolve_package(args.scope.as_deref(), &args.files),
        "bump": map_type_to_bump(&args.kind, args.breaking),
        "changeType": classify_change_type(&args.kind, args.breaking),
        "maintenance": is_maintenance_branch(&args.branch),
        "filtered": FILTERED_DOMAINS.contains(&domain),
        "domainOrder": DOMAIN_ORDER,
    })
}

fn resolve_domain(scope: Option<&str>, files: &[String]) -> &'static str {
    if let Some(domain) = scope.and_then(scope_domain) {
        return domain;
    }
    let counts = counts(files.iter().filter_map(|path| path_domain(path)));
    if counts.len() >= 3 {
        return "core";
    }
    preferred(counts, |_, count| count).unwrap_or("devops")
}

fn scope_domain(scope: &str) -> Option<&'static str> {
    Some(match scope {
        "core" | "api" | "client" | "cookies" | "crypto" | "account" | "session"
        | "instrumentation" | "last-login-method" | "redis-storage" => "core",
        "db" | "adapters" | "drizzle-adapter" | "prisma-adapter" | "kysely-adapter"
        | "mongo-adapter" | "memory-adapter" => "database",
        "oauth-proxy" | "one-tap" | "generic-oauth" | "social-provider" => "oauth",
        "magic-link" | "email-otp" | "phone-number" | "phone" | "username" | "anonymous"
        | "siwe" | "passkey" => "credentials",
        "oauth-provider" | "oidc-provider" | "mcp" | "device-authorization" | "cimd" => "identity",
        "organization" | "admin" | "access" => "organization",
        "two-factor" | "2fa" | "captcha" | "haveibeenpwned" | "rate-limiter" => "security",
        "sso" | "scim" => "enterprise",
        "stripe" | "api-key" => "payments",
        "expo" | "electron" => "platform",
        "cli" | "telemetry" | "i18n" | "test-utils" | "open-api" => "devtools",
        "build" | "ci" | "deps" | "deps-dev" | "knip" => "devops",
        "docs" | "blog" | "landing" => "docs",
        _ => return None,
    })
}

fn path_domain(path: &str) -> Option<&'static str> {
    let (root, path) = path.split_once('/')?;
    match root {
        "docs" | "demo" => return Some("docs"),
        ".github" | "e2e" => return Some("devops"),
        "packages" => {}
        _ => return None,
    }
    let (package, path) = path.split_once('/')?;
    Some(match package {
        "better-auth" => better_auth_domain(path),
        "core" if path.starts_with("src/social-providers/") || path.starts_with("src/oauth2/") => {
            "oauth"
        }
        "core" | "redis-storage" => "core",
        "oauth-provider" | "cimd" => "identity",
        "passkey" => "credentials",
        "sso" | "scim" => "enterprise",
        "stripe" | "api-key" => "payments",
        "drizzle-adapter" | "prisma-adapter" | "mongo-adapter" | "kysely-adapter"
        | "memory-adapter" => "database",
        "expo" | "electron" => "platform",
        "cli" | "telemetry" | "i18n" | "test-utils" => "devtools",
        _ => return None,
    })
}

fn better_auth_domain(path: &str) -> &'static str {
    if path.starts_with("src/api/rate-limiter/") {
        return "security";
    }
    if path.starts_with("src/db/") || path.starts_with("src/adapters/") {
        return "database";
    }
    if path.starts_with("src/oauth2/") {
        return "oauth";
    }
    if path.starts_with("src/integrations/") {
        return "platform";
    }
    let plugin = path
        .strip_prefix("src/plugins/")
        .and_then(|path| path.split_once('/'))
        .map(|(plugin, _)| plugin);
    match plugin {
        Some("oidc-provider" | "mcp" | "device-authorization") => "identity",
        Some("magic-link" | "email-otp" | "phone-number" | "username" | "anonymous" | "siwe") => {
            "credentials"
        }
        Some("two-factor" | "captcha" | "haveibeenpwned") => "security",
        Some("organization" | "admin" | "access") => "organization",
        Some("generic-oauth" | "oauth-proxy" | "one-tap") => "oauth",
        Some("open-api") => "devtools",
        _ => "core",
    }
}

fn resolve_package(scope: Option<&str>, files: &[String]) -> &'static str {
    if let Some(package) = scope
        .filter(|scope| *scope != "telemetry")
        .and_then(publish_name)
    {
        return package;
    }
    let counts = counts(files.iter().filter_map(|path| {
        let (package, _) = path.strip_prefix("packages/")?.split_once('/')?;
        match package {
            "better-auth" | "core" => Some("better-auth"),
            _ => publish_name(package),
        }
    }));
    preferred(counts, |package, count| (package != "better-auth", count)).unwrap_or("better-auth")
}

fn publish_name(package: &str) -> Option<&'static str> {
    Some(match package {
        "cli" => "auth",
        "api-key" => "@better-auth/api-key",
        "cimd" => "@better-auth/cimd",
        "drizzle-adapter" => "@better-auth/drizzle-adapter",
        "electron" => "@better-auth/electron",
        "expo" => "@better-auth/expo",
        "i18n" => "@better-auth/i18n",
        "kysely-adapter" => "@better-auth/kysely-adapter",
        "memory-adapter" => "@better-auth/memory-adapter",
        "mongo-adapter" => "@better-auth/mongo-adapter",
        "oauth-provider" => "@better-auth/oauth-provider",
        "passkey" => "@better-auth/passkey",
        "prisma-adapter" => "@better-auth/prisma-adapter",
        "redis-storage" => "@better-auth/redis-storage",
        "scim" => "@better-auth/scim",
        "sso" => "@better-auth/sso",
        "stripe" => "@better-auth/stripe",
        "telemetry" => "@better-auth/telemetry",
        "test-utils" => "@better-auth/test-utils",
        _ => return None,
    })
}

fn counts(labels: impl Iterator<Item = &'static str>) -> Vec<(&'static str, usize)> {
    let mut counts = Vec::<(&str, usize)>::new();
    for label in labels {
        if let Some((_, count)) = counts.iter_mut().find(|(name, _)| *name == label) {
            *count += 1;
        } else {
            counts.push((label, 1));
        }
    }
    counts
}

fn preferred<K: Ord>(
    counts: Vec<(&'static str, usize)>,
    rank: impl Fn(&str, usize) -> K,
) -> Option<&'static str> {
    counts
        .into_iter()
        .reduce(|first, other| {
            if rank(other.0, other.1) > rank(first.0, first.1) {
                other
            } else {
                first
            }
        })
        .map(|(name, _)| name)
}

fn map_type_to_bump(kind: &str, breaking: bool) -> &'static str {
    if breaking || kind == "feat" {
        return "minor";
    }
    match kind {
        "chore" | "docs" | "ci" | "test" | "style" | "build" => "skip",
        _ => "patch",
    }
}

fn classify_change_type(kind: &str, breaking: bool) -> &'static str {
    if breaking {
        "breaking"
    } else if kind == "feat" {
        "feat"
    } else {
        "fix"
    }
}

fn is_maintenance_branch(branch: &str) -> bool {
    let mut parts = branch.split('.');
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    parts
        .next()
        .and_then(|part| part.strip_prefix('v'))
        .is_some_and(digits)
        && parts.next().is_some_and(digits)
        && parts.next() == Some("x")
        && parts.next().is_none()
}
