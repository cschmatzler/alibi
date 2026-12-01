use super::super::schema_error::{Issues, Path as IssuePath, invalid_type};
use super::{input, markdown};
use ::markdown::{ParseOptions, mdast::Node, to_mdast};
use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

const PROTOCOL: &str = "<!-- better-auth-release-notes:v1 -->";
const BODY_START: &str = "<!-- release-body:start -->";
const BODY_END: &str = "<!-- release-body:end -->";
const RESERVED_MARKERS: [&str; 4] = [
    "<!-- better-auth-release-notes:",
    "<!-- release-version:",
    "<!-- release-head:",
    "<!-- release-body:",
];
const RAW_NOTE: &str = "> [!NOTE]\n> **I'm touching grass.**\n>\n> Rerun `/release-notes` anytime. If I'm back, I'll take it from there. Otherwise, the raw notes below are yours to review and edit.\n\n";
const MERGED_NOTE: &str = "> [!IMPORTANT]\n> **For maintainers:** This PR is already merged. Review and edit the notes above without changing the hidden markers. Re-run the original failed Release workflow when they are ready.";
const DRAFT_NOTE: &str = "> [!TIP]\n> **For maintainers:** You can edit the notes above, but keep the hidden markers intact. If the head changes, this PR returns to Draft. Rerun `/release-notes` after any update. Merging this PR approves the preview.";

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Wrap release notes in the review comment format.
    Wrap {
        #[command(flatten)]
        identity: Identity,
        #[arg(long)]
        body: PathBuf,
        #[arg(long, value_enum, default_value_t)]
        source: Source,
        #[arg(long)]
        fallbacks: Option<String>,
        #[arg(long)]
        merged: bool,
    },
    /// Extract the approved body for a specific version and commit.
    Extract {
        #[command(flatten)]
        identity: Identity,
        #[arg(long)]
        comment: PathBuf,
    },
}

#[derive(Args)]
pub(crate) struct Identity {
    #[arg(long)]
    version: String,
    #[arg(long)]
    head: String,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Clone, Copy, Default, ValueEnum)]
pub(crate) enum Source {
    #[default]
    Ai,
    Raw,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fallback {
    title: String,
    #[serde(deserialize_with = "input::nullable")]
    pr_number: Option<f64>,
    reason: String,
}

pub(crate) fn run(command: Command) -> Result<(), String> {
    let (identity, rendered) = match command {
        Command::Wrap {
            identity,
            body,
            source,
            fallbacks,
            merged,
        } => {
            let fallbacks = parse_fallbacks(fallbacks.as_deref().unwrap_or("[]"))?;
            let body = read(&body)?;
            let rendered = wrap(&identity, &body, source, &fallbacks, merged)?;
            (identity, rendered)
        }
        Command::Extract { identity, comment } => {
            let comment = read(&comment)?;
            let rendered = extract(&identity, &comment)?.to_owned();
            (identity, rendered)
        }
    };
    std::fs::write(&identity.output, rendered)
        .map_err(|error| format!("Could not write {}: {error}", identity.output.display()))
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))
}

fn parse_fallbacks(json: &str) -> Result<Vec<Fallback>, String> {
    fn error(error: impl std::fmt::Display) -> String {
        format!("Invalid release-note fallbacks\n{error}")
    }

    let fallbacks: Value = serde_json::from_str(json).map_err(error)?;
    let mut issues = Issues::default();
    let root = IssuePath::default();
    if let Some(rows) = fallbacks.as_array() {
        if rows.len() > 250 {
            issues.push(&root, "Too big: expected array to have <=250 items");
        }
        for (index, row) in rows.iter().enumerate() {
            let path = root.index(index);
            let Some(entry) = issues.object(&path, Some(row), &["title", "prNumber", "reason"])
            else {
                continue;
            };
            let title_path = path.field("title");
            if let Some(title) = input::nonempty_text(&mut issues, &title_path, entry.get("title"))
            {
                input::max_text_length(&mut issues, &title_path, title, 500);
            }
            input::validate_pr_number(&mut issues, &path.field("prNumber"), entry.get("prNumber"));
            let reason_path = path.field("reason");
            if let Some(reason) = issues.string(&reason_path, entry.get("reason")) {
                let reason = markdown::trim(reason);
                if reason.is_empty() {
                    issues.push(
                        &reason_path,
                        "Too small: expected string to have >=1 characters",
                    );
                }
                input::max_text_length(&mut issues, &reason_path, reason, 500);
            }
        }
    } else {
        issues.push(&root, invalid_type("array", Some(&fallbacks)));
    }
    issues.finish().map_err(error)?;
    serde_json::from_value(fallbacks).map_err(error)
}

fn validate_identity(identity: &Identity) -> Result<(), String> {
    if super::super::strict_version(&identity.version).is_none() {
        return Err("Invalid release version\n✖ must be a strict semantic version".into());
    }
    if identity.head.len() != 40
        || !identity
            .head
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'f' | b'0'..=b'9'))
    {
        return Err(format!("Invalid release head SHA: {}", identity.head));
    }
    Ok(())
}

fn html_blocks(content: &str) -> Vec<::markdown::mdast::Html> {
    let Ok(Node::Root(root)) = to_mdast(content, &ParseOptions::default()) else {
        return Vec::new();
    };
    root.children
        .into_iter()
        .filter_map(|node| match node {
            Node::Html(html) => Some(html),
            _ => None,
        })
        .collect()
}

fn validate_notes(notes: &str) -> Result<(), String> {
    if notes.is_empty() {
        return Err("Release notes cannot be empty".into());
    }
    if html_blocks(notes).iter().any(|node| {
        RESERVED_MARKERS
            .iter()
            .any(|prefix| node.value.starts_with(prefix))
    }) {
        return Err("Release notes cannot contain reserved workflow markers".into());
    }
    Ok(())
}

fn fallback_warning(fallbacks: &[Fallback]) -> String {
    use std::fmt::Write as _;
    if fallbacks.is_empty() {
        return String::new();
    }
    let count = fallbacks.len();
    let number = if count == 1 {
        "note needs"
    } else {
        "notes need"
    };
    let mut warning = format!(
        "> [!WARNING]\n> **{count} release {number} a closer look.**\n>\n> I couldn't confidently improve the copy below, so I kept the original wording.\n>\n"
    );
    for fallback in fallbacks {
        let reference = fallback
            .pr_number
            .map_or_else(String::new, |number| format!("#{number}: "));
        _ = writeln!(
            warning,
            "> - {reference}{}<br><sub>{}</sub>",
            markdown::untrusted_inline(&fallback.title),
            markdown::untrusted_inline(&fallback.reason)
        );
    }
    warning.push_str(">\n> Review or edit the original wording before merging.\n\n");
    warning
}

fn wrap(
    identity: &Identity,
    body: &str,
    source: Source,
    fallbacks: &[Fallback],
    merged: bool,
) -> Result<String, String> {
    validate_identity(identity)?;
    let notes = markdown::trim(body);
    validate_notes(notes)?;
    let preface = match source {
        Source::Ai => fallback_warning(fallbacks),
        Source::Raw => RAW_NOTE.into(),
    };
    let version = &identity.version;
    let head = &identity.head;
    let instructions = if merged { MERGED_NOTE } else { DRAFT_NOTE };
    Ok(format!(
        "{PROTOCOL}\n<!-- release-version:{version} -->\n<!-- release-head:{head} -->\n\n{preface}# Release preview: v{version}\n\n---\n\n{BODY_START}\n\n{notes}\n\n{BODY_END}\n\n---\n\n{instructions}"
    ))
}

fn marker_position<'a>(
    nodes: &'a [::markdown::mdast::Html],
    marker: &str,
) -> Result<Option<&'a ::markdown::unist::Position>, String> {
    let mut matches = nodes.iter().filter(|node| node.value == marker);
    match (matches.next(), matches.next()) {
        (Some(node), None) => Ok(node.position.as_ref()),
        _ => Err(format!("Expected exactly one {marker} marker")),
    }
}

fn extract<'a>(identity: &Identity, comment: &'a str) -> Result<&'a str, String> {
    validate_identity(identity)?;
    let nodes = html_blocks(comment);
    for marker in [
        PROTOCOL.to_owned(),
        format!("<!-- release-version:{} -->", identity.version),
        format!("<!-- release-head:{} -->", identity.head),
    ] {
        _ = marker_position(&nodes, &marker)?;
    }
    let start = marker_position(&nodes, BODY_START)?;
    let end = marker_position(&nodes, BODY_END)?;
    let notes = start
        .zip(end)
        .filter(|(start, end)| start.end.offset < end.start.offset)
        .and_then(|(start, end)| comment.get(start.end.offset..end.start.offset))
        .map(markdown::trim)
        .ok_or_else(|| "Release note body markers are out of order".to_owned())?;
    validate_notes(notes)?;
    Ok(notes)
}
