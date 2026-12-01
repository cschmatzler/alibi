use super::gateway::Gateway;
use super::github::{PullRequest, Reader, parse_repository};
use super::history::set_output;
use super::notes::markdown;
use super::{MAX_SAFE_INTEGER, environment, header, is_maintenance_branch, map_type_to_bump};
use alibi_core::utils::javascript::{is_whitespace, string_to_number, trim};
use regex::Regex;
use serde::Serialize;
use serde_json::value::RawValue;
use std::{path::Path, sync::LazyLock};

const CUBIC_OPEN: &str = "<!-- This is an auto-generated description by cubic. -->";
const CUBIC_CLOSE: &str = "<!-- End of auto-generated description by cubic. -->";
const FALLBACK: &str = "Update user-facing package behavior.";

pub(super) fn run() -> Result<(), String> {
    let repository = environment("GITHUB_REPOSITORY").ok_or("GITHUB_REPOSITORY is required")?;
    let token = environment("GH_TOKEN")
        .or_else(|| environment("GITHUB_TOKEN"))
        .ok_or("GH_TOKEN or GITHUB_TOKEN is required")?;
    let number = pr_number().ok_or("PR_NUMBER must be a positive integer")?;
    let (owner, repo) = parse_repository(&repository)?;
    let reader = Reader::new(
        owner,
        repo,
        &token,
        environment("GITHUB_API_URL").as_deref(),
    )?;
    let force = environment("FORCE").as_deref() == Some("true");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(recommend(&reader, force, number))
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    reason = "the range check guarantees a positive safe integer"
)]
fn pr_number() -> Option<u64> {
    let number = string_to_number(&environment("PR_NUMBER")?)?;
    (number.fract() == 0.0 && (1.0..=MAX_SAFE_INTEGER as f64).contains(&number))
        .then(|| number as u64)
}

async fn recommend(reader: &Reader, force: bool, number: u64) -> Result<(), String> {
    println!("Analyzing PR #{number}");
    let pr = reader
        .pull_request(number)
        .await?
        .ok_or_else(|| format!("Pull request #{number} was not found"))?;
    if pr.head_ref == "next" && pr.base_ref == "main" && !pr.is_fork {
        println!("Skipping: promote PR (next → main) — already versioned");
        return skipped("promote PR (next → main) already contains versioned changesets");
    }
    let conventional = header::parse(&pr.title)?;
    let bump = map_type_to_bump(&conventional.kind, conventional.breaking);
    let Some(bump) = eligible_bump(&pr, force, number, &conventional.kind, bump)? else {
        return Ok(());
    };
    let cubic_summary = cubic_summary(&pr.body);
    let fallback_source = if !cubic_summary.is_empty() {
        cubic_summary
    } else if !conventional.subject.is_empty() {
        &conventional.subject
    } else {
        &pr.title
    };
    let fallback = valid_description(fallback_source).unwrap_or(FALLBACK);
    let files = &pr.files[..pr.files.len().min(50)];
    let diff = alibi_core::utils::json::to_string(&pr.diff).map_err(|error| error.to_string())?;
    let diff = RawValue::from_string(diff).map_err(|error| error.to_string())?;
    let prompt = serde_json::to_string_pretty(&RewritePrompt {
        title: &pr.title,
        bump,
        changed_files: files,
        cubic_summary,
        diff: &diff,
    })
    .map_err(|error| error.to_string())?;
    let description = match Gateway::from_environment() {
        Ok(gateway) => gateway.changeset(prompt).await,
        Err(error) => Err(error),
    }
    .unwrap_or_else(|error| {
        eprintln!("AI changeset rewrite failed; using deterministic fallback: {error}");
        fallback.to_owned()
    });
    println!("Analysis complete:");
    for (name, value) in [
        ("skip", "false"),
        ("bump", bump),
        ("frontmatter", &format!("\"better-auth\": {bump}")),
        ("pr_title", &pr.title),
        ("cubic_summary", cubic_summary),
        ("fallback_description", fallback),
        ("description", &description),
        ("changed_files", &files.join("\n")),
    ] {
        output(name, value)?;
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RewritePrompt<'a> {
    title: &'a str,
    bump: &'a str,
    changed_files: &'a [String],
    cubic_summary: &'a str,
    diff: &'a RawValue,
}

fn eligible_bump(
    pr: &PullRequest,
    force: bool,
    number: u64,
    kind: &str,
    bump: &'static str,
) -> Result<Option<&'static str>, String> {
    let touches_packages = pr.files.iter().any(|file| {
        file.starts_with("packages/") && !file.starts_with("packages/release-tooling/")
    });
    let generated = format!(".changeset/pr-{number}.md");
    let has_auto = pr.files.contains(&generated);
    let has_manual = pr.files.iter().any(|file| {
        file.starts_with(".changeset/")
            && file.ends_with(".md")
            && !file.ends_with("README.md")
            && file != &generated
    });
    if force {
        println!("FORCE mode: skip gates bypassed");
        if has_manual {
            output("has_existing", "true")?;
        }
        if !touches_packages {
            return skip("no publishable package files changed");
        }
    } else if has_manual {
        return skip("manual changeset already exists");
    } else if pr.labels.iter().any(|label| label == "skip-changeset") {
        return skip("skip-changeset label");
    } else if bump == "skip" {
        return skip(&format!("type \"{kind}\" does not need a changeset"));
    } else if !touches_packages {
        return skip("no package files changed");
    }
    if has_auto {
        output("has_existing", "true")?;
    }
    let bump = if bump == "skip" { "patch" } else { bump };
    let patch_only = pr.base_ref == "main" || is_maintenance_branch(&pr.base_ref);
    if patch_only && bump != "patch" {
        if !force {
            return skip(&format!(
                "{bump} bump on {} (patch only). Retarget this PR to next.",
                pr.base_ref
            ));
        }
        println!(
            "Capping {bump} to patch on {} (patch-only branch)",
            pr.base_ref
        );
        return Ok(Some("patch"));
    }
    Ok(Some(bump))
}

fn skip(reason: &str) -> Result<Option<&'static str>, String> {
    println!("Skipping: {reason}");
    skipped(reason)?;
    Ok(None)
}

fn skipped(reason: &str) -> Result<(), String> {
    output("skip", "true")?;
    output("skip_reason", reason)
}

fn output(name: &str, value: &str) -> Result<(), String> {
    set_output(Path::new("."), name, value)
}

#[expect(
    clippy::expect_used,
    reason = "constant patterns from the pinned description format"
)]
fn cubic_summary(body: &str) -> &str {
    static PREAMBLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^---\s*\n").expect("valid separator pattern"));
    static HEADING: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^## Summary by cubic\s*\n+").expect("valid heading pattern"));
    static END: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\n\s*- (\*\*|(?-u:\w))|<sup>").expect("valid end pattern"));
    let Some(block) = body
        .find(CUBIC_OPEN)
        .zip(body.find(CUBIC_CLOSE))
        .and_then(|(start, end)| body.get(start + CUBIC_OPEN.len()..end))
    else {
        return "";
    };
    let block = trim(block);
    let block = PREAMBLE
        .find(block)
        .map_or(block, |matched| &block[matched.end()..]);
    let block = HEADING
        .find(block)
        .map_or(block, |matched| &block[matched.end()..]);
    trim(
        END.find(block)
            .map_or(block, |matched| &block[..matched.start()]),
    )
}

pub(super) fn description_issues(description: &str) -> impl Iterator<Item = &'static str> {
    let description = trim(description);
    let words = description
        .split(is_whitespace)
        .filter(|word| !word.is_empty())
        .count();
    let lowercase = description.to_ascii_lowercase();
    [
        description.is_empty().then_some("too_small"),
        (description.chars().count() > 2_000).then_some("too_big"),
        (words > 200).then_some("custom"),
        description.contains("```").then_some("custom"),
        lowercase
            .contains("<!-- auto-changeset -->")
            .then_some("custom"),
        lowercase
            .contains("**commit this changeset**")
            .then_some("custom"),
        markdown::unsupported_description(description).then_some("custom"),
    ]
    .into_iter()
    .flatten()
}

fn valid_description(description: &str) -> Option<&str> {
    description_issues(description)
        .next()
        .is_none()
        .then(|| trim(description))
}
