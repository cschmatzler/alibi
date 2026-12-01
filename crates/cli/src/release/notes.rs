pub(super) mod comment;
mod input;
pub(super) mod markdown;
pub(super) mod rewrite;

use super::FILTERED_DOMAINS;
use icu_collator::{Collator, CollatorPreferences, options::CollatorOptions};
use input::{ChangeType, Entry, Manifest, Rewrite, Rewrites};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const TITLE_LIMIT: usize = 300;
const MIGRATION_LIMIT: usize = 500;

pub(super) fn run(manifest: &Path, rewrites: &Path, output: &Path) -> Result<(), String> {
    let manifest = input::read_manifest(manifest)?;
    let rewrites = input::read_rewrites(rewrites)?;
    let approved = approved_rewrites(&manifest, rewrites)?;
    let body = render(&manifest, &approved)?;
    std::fs::write(output, body)
        .map_err(|error| format!("Could not write {}: {error}", output.display()))?;
    println!("Wrote AI-rewritten release notes to {}", output.display());
    Ok(())
}

pub(super) fn render_collected(manifest: serde_json::Value) -> Result<String, String> {
    let manifest = input::parse_manifest(manifest).map_err(|error| {
        format!("Release manifest must contain at least one valid entry\n{error}")
    })?;
    render(&manifest, &HashMap::new())
}

struct ApprovedRewrite {
    title: String,
    migration: Option<String>,
}

fn approved_rewrites(
    manifest: &Manifest,
    rewrites: Rewrites,
) -> Result<HashMap<String, ApprovedRewrite>, String> {
    // The last entry supplies context when a change appears in multiple packages.
    let entries: HashMap<_, _> = manifest
        .entries
        .iter()
        .map(|entry| (entry.rewrite_key.as_str(), entry))
        .collect();
    let mut ids: Vec<_> = rewrites
        .rewrites
        .iter()
        .map(|rewrite| rewrite.id.as_str())
        .collect();
    ids.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    if ids.windows(2).any(|pair| matches!(pair, [a, b] if a == b))
        || ids.iter().any(|id| !entries.contains_key(id))
    {
        let mut expected: Vec<_> = entries.keys().copied().collect();
        expected.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        return Err(format!(
            "AI rewrite IDs did not match the manifest: expected {}, received {}",
            expected.join(", "),
            ids.join(", ")
        ));
    }

    let mut approved = HashMap::new();
    for rewrite in rewrites.rewrites {
        let Some(entry) = entries.get(rewrite.id.as_str()) else {
            continue;
        };
        match approve_rewrite(
            &rewrite,
            entry.change_type,
            entry.changeset_description.as_deref(),
        ) {
            Ok(copy) => {
                _ = approved.insert(rewrite.id, copy);
            }
            Err(error) => eprintln!("Using deterministic copy for {}: {error}", rewrite.id),
        }
    }
    Ok(approved)
}

fn approve_rewrite(
    rewrite: &Rewrite,
    change_type: ChangeType,
    changeset_description: Option<&str>,
) -> Result<ApprovedRewrite, String> {
    let title = validated_copy(&rewrite.title, "title", &rewrite.id, TITLE_LIMIT)?;
    let migration = rewrite
        .migration
        .as_deref()
        .map(markdown::trim)
        .filter(|text| !text.is_empty())
        .map(|text| validated_copy(text, "migration", &rewrite.id, MIGRATION_LIMIT))
        .transpose()?;
    if change_type == ChangeType::Breaking && migration.is_none() {
        return Err(format!(
            "Breaking AI rewrite {} must have a single-line migration",
            rewrite.id
        ));
    }
    if let Some(text) = &migration
        && markdown::inline_code(text).iter().any(|code| {
            !changeset_description.is_some_and(|description| description.contains(code))
        })
    {
        return Err(format!(
            "AI rewrite {} migration quotes code that is not in the changeset",
            rewrite.id
        ));
    }
    Ok(ApprovedRewrite { title, migration })
}

fn validated_copy(value: &str, field: &str, id: &str, maximum: usize) -> Result<String, String> {
    let value = markdown::trim(value);
    if value.is_empty() || value.contains(['\n', '\r']) {
        return Err(format!("AI rewrite {id} must have a single-line {field}"));
    }
    if value.encode_utf16().count() > maximum {
        return Err(format!(
            "AI rewrite {id} {field} exceeds {maximum} characters"
        ));
    }
    if markdown::unsupported_inline(value) {
        return Err(format!(
            "AI rewrite {id} {field} contains unsupported Markdown"
        ));
    }
    Ok(value.to_owned())
}

fn visible(entry: &Entry) -> bool {
    !FILTERED_DOMAINS.contains(&entry.domain.as_str())
        || entry
            .changeset_description
            .as_ref()
            .is_some_and(|text| !text.is_empty())
}

fn pr_link(entry: &Entry, repository: &str) -> String {
    entry.pr_number.map_or_else(String::new, |number| {
        format!(" ([#{number}](https://github.com/{repository}/pull/{number}))")
    })
}

fn append_actions(
    lines: &mut Vec<String>,
    manifest: &Manifest,
    rewrites: &HashMap<String, ApprovedRewrite>,
) {
    let mut actions = Vec::new();
    let mut seen = HashSet::new();
    for entry in manifest.entries.iter().filter(|entry| visible(entry)) {
        let migration = rewrites
            .get(&entry.rewrite_key)
            .and_then(|copy| copy.migration.as_deref());
        if (migration.is_none() && entry.change_type != ChangeType::Breaking)
            || !seen.insert(entry.rewrite_key.as_str())
        {
            continue;
        }
        let title =
            migration.map_or_else(|| markdown::untrusted_inline(&entry.title), str::to_owned);
        actions.push(format!(
            "> - {title}{}",
            pr_link(entry, &manifest.repository)
        ));
        if migration.is_none()
            && let Some(description) = entry.changeset_description.as_deref()
            && !description.is_empty()
            && !markdown::unsupported_description(description)
        {
            actions.push(">".into());
            actions.extend(description.split('\n').map(|line| {
                if line.is_empty() {
                    ">".into()
                } else {
                    format!(">   {line}")
                }
            }));
        }
    }
    if !actions.is_empty() {
        lines.extend([
            "> [!IMPORTANT]".into(),
            "> **Action required**".into(),
            ">".into(),
        ]);
        lines.extend(actions);
        lines.push(String::new());
    }
}

fn render(
    manifest: &Manifest,
    rewrites: &HashMap<String, ApprovedRewrite>,
) -> Result<String, String> {
    let collator = Collator::try_new(CollatorPreferences::default(), CollatorOptions::default())
        .map_err(|error| error.to_string())?;
    let mut lines = Vec::new();
    let repository = &manifest.repository;
    let version = &manifest.version;
    if version.patch == 0 && version.pre.is_empty() {
        let (major, minor) = (version.major, version.minor);
        lines.push(format!("**Blog post:** [Better Auth {major}.{minor}](https://better-auth.com/blog/{major}-{minor})"));
        lines.push(String::new());
    }
    append_actions(&mut lines, manifest, rewrites);

    let mut packages: indexmap::IndexMap<&str, Vec<&Entry>> = indexmap::IndexMap::new();
    let mut contributors = indexmap::IndexSet::new();
    for entry in manifest.entries.iter().filter(|entry| visible(entry)) {
        packages.entry(&entry.package_name).or_default().push(entry);
        if entry.author != "unknown" {
            _ = contributors.insert(entry.author.as_str());
        }
        contributors.extend(entry.commit_authors.iter().map(String::as_str));
    }
    let mut packages: Vec<_> = packages.into_iter().collect();
    let package_priority = |name: &str, entries: &[&Entry]| {
        (
            name == "better-auth",
            entries
                .iter()
                .filter(|entry| entry.change_type == ChangeType::Breaking)
                .count(),
            entries.len(),
        )
    };
    packages.sort_by(|(left, left_entries), (right, right_entries)| {
        package_priority(right, right_entries)
            .cmp(&package_priority(left, left_entries))
            .then_with(|| collator.compare(left, right))
    });

    for (name, mut entries) in packages {
        let metadata = manifest
            .package_metadata
            .get(name)
            .ok_or_else(|| format!("Release manifest is missing metadata for {name}"))?;
        let new_package = if metadata.new_package { " ✨" } else { "" };
        lines.push(format!("## `{name}`{new_package}"));
        lines.push(String::new());
        entries.sort_by(|a, b| {
            a.change_type
                .cmp(&b.change_type)
                .then_with(|| collator.compare(&a.title, &b.title))
        });
        for group in entries.chunk_by(|a, b| a.change_type == b.change_type) {
            let Some(first) = group.first() else { continue };
            lines.push(first.change_type.heading().into());
            lines.push(String::new());
            for entry in group {
                let title = rewrites.get(&entry.rewrite_key).map_or_else(
                    || markdown::untrusted_inline(&entry.title),
                    |copy| copy.title.clone(),
                );
                lines.push(format!("- {title}{}", pr_link(entry, repository)));
            }
            lines.push(String::new());
        }
        let (label, caption) = metadata.reference_label.link_text();
        lines.push(format!("{caption} [`{label}`]({})", metadata.reference_url));
        lines.push(String::new());
    }

    if !contributors.is_empty() {
        lines.extend([
            "## Contributors".into(),
            String::new(),
            "Thanks to everyone who contributed to this release:".into(),
            String::new(),
        ]);
        let mut contributors: Vec<_> = contributors
            .into_iter()
            .map(|login| (login, login.to_lowercase()))
            .collect();
        contributors.sort_by(|(_, a), (_, b)| collator.compare(a, b));
        lines.push(
            contributors
                .into_iter()
                .map(|(login, _)| format!("@{login}"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        lines.push(String::new());
    }
    let tags = format!("{}...v{version}", manifest.previous_tag);
    lines.push(format!(
        "**Full changelog:** [`{tags}`](https://github.com/{repository}/compare/{tags})"
    ));
    Ok(lines.join("\n"))
}
