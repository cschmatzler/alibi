mod github;

use super::history::{
    Git, PRE_RELEASE_STATE, changeset_ids, prerelease_changesets, previous_tag, set_output,
    valid_changeset_id, version_commit,
};
use super::{
    DOMAIN_ORDER, classify_change_type, header, notes, release_version, resolve_domain,
    resolve_package,
};
use alibi_core::utils::javascript::trim;
use github::Reader;
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use semver::Version;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    version: String,
    #[arg(long, default_value = "")]
    branch: String,
    #[arg(long, default_value = "")]
    commit_ref: String,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry<'a> {
    id: String,
    rewrite_key: String,
    title: String,
    changeset_description: &'a str,
    pr_number: Option<u64>,
    author: String,
    commit_authors: Vec<String>,
    domain: &'static str,
    package_name: &'a str,
    change_type: &'static str,
    breaking: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RewriteContext<'a> {
    title: &'a str,
    changeset_description: &'a str,
    pr_number: Option<u64>,
    package_names: IndexSet<&'a str>,
    change_type: &'static str,
}

pub(super) fn run(args: Args) -> Result<(), String> {
    let version = release_version(&args.version)?;
    let repository = environment("GITHUB_REPOSITORY")
        .ok_or_else(|| "GITHUB_REPOSITORY is required".to_owned())?;
    let (owner, repo) = repository
        .split_once('/')
        .filter(|(owner, repo)| !owner.is_empty() && !repo.is_empty() && !repo.contains('/'))
        .ok_or_else(|| format!("Invalid GitHub repository: {repository}"))?;
    let git = Git::new("HEAD")?;
    let commit = if !args.commit_ref.is_empty() {
        args.commit_ref
    } else if let Some(sha) = environment("GITHUB_SHA") {
        sha
    } else {
        trim(&git.run(&["rev-parse", "HEAD"])?).to_owned()
    };
    if commit.starts_with('-') {
        return Err("A Git branch or commit is required".into());
    }
    let reader = environment("GH_TOKEN")
        .or_else(|| environment("GITHUB_TOKEN"))
        .map(|token| {
            Reader::new(
                owner,
                repo,
                &token,
                environment("GITHUB_API_URL").as_deref(),
            )
        })
        .transpose()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?
        .block_on(collect_release(
            &git,
            reader.as_ref(),
            &repository,
            &version,
            &args.branch,
            &commit,
            args.dry_run,
        ))
}

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

async fn collect_release(
    git: &Git,
    reader: Option<&Reader>,
    repository: &str,
    version: &Version,
    branch: &str,
    commit: &str,
    dry_run: bool,
) -> Result<(), String> {
    let previous = previous_tag(git, version, commit)?;
    let prerelease = !version.pre.is_empty();
    let release_type = if prerelease { "pre-release" } else { "stable" };
    let displayed_branch = if branch.is_empty() { "HEAD" } else { branch };
    let short_commit: String = commit.chars().take(12).collect();
    println!("Generating release notes for v{version}");
    println!("  Previous tag: {previous}");
    println!("  Release type: {release_type}");
    println!("  Branch: {displayed_branch}");
    println!("  Commit: {short_commit}\n");
    println!("Collecting entries...");

    let commits = release_commits(git, reader, &previous, commit).await?;
    let changesets = changesets(git, version, &previous, commit)?;
    let entries = entries(git, reader, commits, &changesets, version).await?;
    println!("  Found {} entries\n", entries.len());
    let metadata = package_metadata(git, repository, &entries, &previous, commit)?;
    let manifest = json!({
        "repository": repository,
        "version": version.to_string(),
        "commitRef": commit,
        "entries": entries,
        "previousTag": previous,
        "packageMetadata": metadata,
    });
    let body = notes::render_collected(manifest.clone())?;
    let context = rewrite_context(&entries)?;
    if dry_run {
        println!("=== DRY RUN — Raw changelog ===\n\n{body}");
        println!("\n=== Rewrite context (for AI) ===\n\n{context}");
        return Ok(());
    }

    let raw_file = format!(".release-notes-raw-{version}.md");
    let manifest_file = format!(".release-notes-manifest-{version}.json");
    let context_file = format!(".release-notes-context-{version}.json");
    let manifest = serde_json::to_string_pretty(&manifest).map_err(|error| error.to_string())?;
    for (name, value) in [
        (&raw_file, body),
        (&manifest_file, manifest),
        (&context_file, context),
    ] {
        std::fs::write(git.directory.join(name), value)
            .map_err(|error| format!("Could not write {name}: {error}"))?;
    }
    println!("Wrote raw changelog to {raw_file}");
    println!("Wrote release manifest to {manifest_file}");
    println!("Wrote AI rewrite context to {context_file}");
    let version = version.to_string();
    let beta = if prerelease { "true" } else { "false" };
    for (name, value) in [
        ("version", version.as_str()),
        ("previous_tag", previous.as_str()),
        ("is_beta", beta),
        ("raw_changelog_path", raw_file.as_str()),
        ("manifest_path", manifest_file.as_str()),
        ("context_path", context_file.as_str()),
    ] {
        set_output(&git.directory, name, value)?;
    }
    Ok(())
}

fn package_dir(name: &str) -> String {
    if name == "auth" {
        "packages/cli".into()
    } else {
        format!(
            "packages/{}",
            name.strip_prefix("@better-auth/").unwrap_or(name)
        )
    }
}

fn package_metadata(
    git: &Git,
    repository: &str,
    entries: &[Entry<'_>],
    previous: &str,
    commit: &str,
) -> Result<IndexMap<String, Value>, String> {
    let mut metadata = IndexMap::new();
    let names: IndexSet<_> = entries.iter().map(|entry| entry.package_name).collect();
    for name in names {
        let directory = package_dir(name);
        let new_package = !git.succeeds(&[
            "cat-file",
            "-e",
            &format!("{previous}:{directory}/package.json"),
        ])?;
        let reference_label = if git.succeeds(&[
            "cat-file",
            "-e",
            &format!("{commit}:{directory}/CHANGELOG.md"),
        ])? {
            "CHANGELOG"
        } else {
            "README"
        };
        _ = metadata.insert(name.to_owned(), json!({
            "newPackage": new_package,
            "referenceLabel": reference_label,
            "referenceUrl": format!("https://github.com/{repository}/blob/{commit}/{directory}/{reference_label}.md"),
        }));
    }
    metadata
        .sort_by_cached_key(|key, _| alibi_core::utils::json::array_index(key).unwrap_or(u32::MAX));
    Ok(metadata)
}

fn rewrite_context(entries: &[Entry<'_>]) -> Result<String, String> {
    let mut context: IndexMap<&str, RewriteContext<'_>> = IndexMap::new();
    for entry in entries {
        let row = context
            .entry(&entry.rewrite_key)
            .or_insert_with(|| RewriteContext {
                title: &entry.title,
                changeset_description: entry.changeset_description,
                pr_number: entry.pr_number,
                package_names: IndexSet::new(),
                change_type: entry.change_type,
            });
        _ = row.package_names.insert(entry.package_name);
    }
    context
        .sort_by_cached_key(|key, _| alibi_core::utils::json::array_index(key).unwrap_or(u32::MAX));
    serde_json::to_string_pretty(&context).map_err(|error| error.to_string())
}

#[expect(clippy::expect_used, reason = "constant release commit patterns")]
static NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\(#([0-9]+)\)").expect("valid pattern"));
#[expect(clippy::expect_used, reason = "constant release commit patterns")]
static RELEASE_NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[#([0-9]+)\]\([^)]*/pull/[0-9]+\)").expect("valid pattern"));

fn pr_number(subject: &str) -> Option<(&str, u64)> {
    let (body, number) = subject.strip_suffix(')')?.rsplit_once("(#")?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((body, number.parse().ok()?))
}

struct Commit {
    hash: String,
    message: String,
}

async fn release_commits(
    git: &Git,
    reader: Option<&Reader>,
    previous: &str,
    reference: &str,
) -> Result<IndexMap<String, Commit>, String> {
    let mut released = HashSet::new();
    let mut published = None;
    let base = if git.succeeds(&["merge-base", "--is-ancestor", previous, reference])? {
        previous.to_owned()
    } else {
        let base = trim(&git.run(&["merge-base", previous, reference])?).to_owned();
        println!(
            "  Cherry-pick mode: common ancestor {}",
            base.chars().take(7).collect::<String>()
        );
        let log = git.run(&["log", &format!("{base}..{previous}"), "--oneline"])?;
        released.extend(
            NUMBER
                .captures_iter(&log)
                .map(|captures| captures[1].to_owned()),
        );
        if let Some(reader) = reader
            && let Some(body) = reader.release(previous).await?
        {
            let numbers: HashSet<_> = RELEASE_NUMBER
                .captures_iter(&body)
                .map(|captures| captures[1].to_owned())
                .collect();
            println!("  Previous release body references {} PRs", numbers.len());
            published = Some(numbers);
        }
        base
    };
    let log = git.run(&[
        "log",
        &format!("{base}..{reference}"),
        "--no-merges",
        "--format=%H %s",
    ])?;
    let mut lines: Vec<_> = trim(&log).lines().filter(|line| !line.is_empty()).collect();
    if !released.is_empty() {
        let before = lines.len();
        lines.retain(|line| {
            NUMBER.captures(line).is_none_or(|captures| {
                !released.contains(&captures[1])
                    || published
                        .as_ref()
                        .is_some_and(|prs| !prs.contains(&captures[1]))
            })
        });
        let label = if published.is_some() {
            "already-published"
        } else {
            "already-released"
        };
        println!("  Filtered {} {label} PRs", before - lines.len());
    }
    let mut seen: IndexMap<String, Commit> = IndexMap::new();
    for line in lines {
        let (hash, message) = line.split_once(' ').unwrap_or((line, ""));
        if let Some(original) = message
            .strip_prefix("Revert \"")
            .and_then(|line| line.strip_suffix('"'))
            .filter(|line| !line.is_empty())
        {
            if seen.shift_remove(original).is_some() {
                continue;
            }
        } else if seen
            .shift_remove(&format!("Revert \"{message}\""))
            .is_some()
        {
            continue;
        }
        _ = seen.insert(
            message.to_owned(),
            Commit {
                hash: hash.into(),
                message: message.into(),
            },
        );
    }
    Ok(seen)
}

#[derive(Default)]
struct Changesets {
    records: Vec<Changeset>,
    by_pr: HashMap<u64, Vec<usize>>,
    orphans: Vec<usize>,
    by_description: HashMap<String, usize>,
}

struct Changeset {
    id: String,
    packages: Vec<String>,
    description: String,
    breaking: bool,
}

fn find_consumed_changesets(
    git: &Git,
    version: &Version,
    previous: &str,
    reference: &str,
) -> Result<Option<(String, IndexSet<String>)>, String> {
    let Some(version_ref) = version_commit(git, previous, version, reference)? else {
        return Ok(None);
    };
    let history = git.run(&[
        "rev-list",
        &format!("{previous}..{version_ref}"),
        "--",
        ".changeset/",
    ])?;
    for commit in history.lines() {
        let parents = git.run(&["rev-list", "--parents", "-n", "1", commit])?;
        for parent in parents.split_ascii_whitespace().skip(1) {
            let files = git.run(&[
                "diff",
                "--diff-filter=D",
                "--name-only",
                parent,
                commit,
                "--",
                ".changeset/",
            ])?;
            let ids: IndexSet<_> = changeset_ids(&files).map(str::to_owned).collect();
            if !ids.is_empty() {
                return Ok(Some((parent.to_owned(), ids)));
            }
        }
    }
    Ok(None)
}

fn changesets(
    git: &Git,
    version: &Version,
    previous: &str,
    reference: &str,
) -> Result<Changesets, String> {
    let (effective_ref, ids) = if let Some(state) = git.read_file(reference, PRE_RELEASE_STATE)? {
        let ids = prerelease_changesets(&state, reference)?
            .into_iter()
            .filter(|id| valid_changeset_id(id))
            .collect();
        (reference.to_owned(), ids)
    } else if let Some(snapshot) = find_consumed_changesets(git, version, previous, reference)? {
        snapshot
    } else {
        let files = git.run(&["ls-tree", "-r", "--name-only", reference, ".changeset/"])?;
        (
            reference.to_owned(),
            changeset_ids(&files).map(str::to_owned).collect(),
        )
    };
    let mut changesets = Changesets::default();
    for id in ids {
        let path = format!(".changeset/{id}.md");
        let content = git.run(&["show", &format!("{effective_ref}:{path}")])?;
        let parsed = parse_changeset(id, &content);
        if parsed.description.is_empty() {
            continue;
        }
        let pr = if let Some(number) = parsed
            .id
            .strip_prefix("pr-")
            .and_then(|id| id.parse::<u64>().ok())
        {
            Some(number)
        } else {
            let subject = git.run(&[
                "log",
                "--diff-filter=A",
                "--format=%s",
                "-n",
                "1",
                &effective_ref,
                "--",
                &path,
            ])?;
            pr_number(trim(&subject)).map(|(_, number)| number)
        };
        let index = changesets.records.len();
        if let Some(number) = pr.filter(|number| *number > 0) {
            changesets.by_pr.entry(number).or_default().push(index);
        } else {
            changesets.orphans.push(index);
            let first_line = trim(parsed.description.split('\n').next().unwrap_or_default());
            if !first_line.is_empty() {
                _ = changesets
                    .by_description
                    .insert(first_line.to_lowercase(), index);
            }
        }
        changesets.records.push(parsed);
    }
    let count: usize = changesets.by_pr.values().map(Vec::len).sum();
    if count > 0 || !changesets.orphans.is_empty() {
        println!(
            "  Loaded {count} changeset descriptions, {} orphans",
            changesets.orphans.len()
        );
    }
    Ok(changesets)
}

#[expect(clippy::expect_used, reason = "constant changeset frontmatter pattern")]
static PACKAGE_BUMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^"?([^"\r\n\u{2028}\u{2029}]+)"?\s*:\s*(.+)$"#).expect("valid pattern")
});

fn parse_changeset(id: String, content: &str) -> Changeset {
    let mut packages = IndexMap::new();
    let mut parts = content.splitn(3, "---");
    let _prefix = parts.next();
    let frontmatter = parts.next();
    let description = if let (Some(frontmatter), Some(description)) = (frontmatter, parts.next()) {
        for line in frontmatter.split('\n') {
            if let Some(fields) = PACKAGE_BUMP.captures(line) {
                _ = packages.insert(trim(&fields[1]).to_owned(), trim(&fields[2]).to_owned());
            }
        }
        description
    } else {
        content
    };
    _ = packages.shift_remove("__proto__");
    packages
        .sort_by_cached_key(|key, _| alibi_core::utils::json::array_index(key).unwrap_or(u32::MAX));
    Changeset {
        id,
        description: trim(description).into(),
        breaking: packages.values().any(|bump| bump == "major"),
        packages: packages.into_keys().collect(),
    }
}

fn release_title(title: &str) -> String {
    if title.encode_utf16().count() <= 500 {
        return title.to_owned();
    }
    let mut utf16 = 0;
    let boundary = title
        .char_indices()
        .find_map(|(index, ch)| {
            utf16 += ch.len_utf16();
            (utf16 > 499).then_some(index)
        })
        .unwrap_or(title.len());
    let head = &title[..boundary];
    let head = head
        .rsplit_once(' ')
        .filter(|(head, _)| !head.is_empty())
        .map_or(head, |(head, _)| head);
    format!(
        "{}…",
        head.trim_end_matches(alibi_core::utils::javascript::is_whitespace)
    )
}

fn previous_beta_changesets(version: &Version, git: &Git) -> Result<IndexSet<String>, String> {
    let predecessor = version
        .pre
        .as_str()
        .split_once('.')
        .and_then(|(kind, index)| {
            if !matches!(kind, "alpha" | "beta" | "rc") {
                return None;
            }
            let index = index.parse::<u64>().ok()?.checked_sub(1)?;
            Some(format!(
                "v{}.{}.{}-{kind}.{index}",
                version.major, version.minor, version.patch
            ))
        });
    if let Some(tag) = predecessor
        && let Some(state) = git.read_file(&tag, PRE_RELEASE_STATE)?
    {
        return prerelease_changesets(&state, &tag);
    }
    Ok(IndexSet::new())
}

async fn entries<'a>(
    git: &Git,
    reader: Option<&Reader>,
    commits: IndexMap<String, Commit>,
    changesets: &'a Changesets,
    version: &Version,
) -> Result<Vec<Entry<'a>>, String> {
    let mut entries = Vec::new();
    let mut seen_prs = HashSet::new();
    let mut consumed_orphans = HashSet::new();
    for Commit { hash, message } in commits.values() {
        let Some((_, number)) = pr_number(message) else {
            continue;
        };
        if seen_prs.contains(&number) {
            continue;
        }
        let parsed = header::parse(message)?;
        let subject = parsed.subject.as_str();
        let subject = trim(pr_number(subject).map_or(subject, |(text, _)| text));
        let by_description = changesets.by_description.get(&subject.to_lowercase());
        let used = changesets
            .by_pr
            .get(&number)
            .map(Vec::as_slice)
            .or_else(|| by_description.map(std::slice::from_ref));
        if let Some(index) = by_description {
            _ = consumed_orphans.insert(*index);
        }
        let Some(used) = used else {
            continue;
        };
        _ = seen_prs.insert(number);
        let (info, authors) = if let Some(reader) = reader {
            (
                reader.pull_request(number).await?,
                reader.commit_authors(hash).await?,
            )
        } else {
            (None, Vec::new())
        };
        let author = info.as_ref().map_or("unknown", |pr| &pr.author);
        let title = info.as_ref().map_or(subject, |pr| &pr.title);
        let scope = (!parsed.scope.is_empty()).then_some(parsed.scope.as_str());
        let files = info
            .as_ref()
            .map_or(&[] as &[String], |pr| pr.files.as_slice());
        let domain = info
            .as_ref()
            .and_then(|pr| {
                pr.labels
                    .iter()
                    .find_map(|label| DOMAIN_ORDER.iter().copied().find(|domain| label == *domain))
            })
            .unwrap_or_else(|| resolve_domain(scope, files));
        let kind = parsed.kind.as_str();
        for (index, record) in used
            .iter()
            .filter_map(|index| changesets.records.get(*index))
            .enumerate()
        {
            let breaking = record.breaking
                || parsed.breaking
                || info
                    .as_ref()
                    .is_some_and(|pr| pr.labels.iter().any(|label| label == "breaking"));
            let rewrite_key = if index == 0 {
                format!("pr-{number}")
            } else {
                format!("pr-{number}:{}", record.id)
            };
            let packages = package_names(record, scope, files);
            for name in packages {
                entries.push(Entry {
                    id: format!("{rewrite_key}:{name}"),
                    rewrite_key: rewrite_key.clone(),
                    title: title.into(),
                    changeset_description: &record.description,
                    pr_number: Some(number),
                    author: author.into(),
                    commit_authors: authors.clone(),
                    domain,
                    package_name: name,
                    change_type: classify_change_type(kind, breaking),
                    breaking,
                });
            }
        }
    }
    let previous = previous_beta_changesets(version, git)?;
    for (index, record) in changesets
        .orphans
        .iter()
        .filter_map(|index| Some((index, changesets.records.get(*index)?)))
    {
        if consumed_orphans.contains(index) || previous.contains(&record.id) {
            continue;
        }
        if let Some(prefix) = record.id.strip_prefix("commit-")
            && !prefix.is_empty()
            && prefix
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'f' | b'0'..=b'9'))
            && !commits
                .values()
                .any(|commit| commit.hash.starts_with(prefix))
        {
            continue;
        }
        let files: Vec<_> = record
            .packages
            .iter()
            .map(|name| format!("{}/", package_dir(name)))
            .collect();
        let domain = resolve_domain(None, &files);
        let title = release_title(record.description.split('\n').next().unwrap_or_default());
        for name in package_names(record, None, &files) {
            entries.push(Entry {
                id: format!("{}:{name}", record.id),
                rewrite_key: record.id.clone(),
                title: title.clone(),
                changeset_description: &record.description,
                pr_number: None,
                author: "unknown".into(),
                commit_authors: Vec::new(),
                domain,
                package_name: name,
                change_type: classify_change_type("fix", record.breaking),
                breaking: record.breaking,
            });
        }
    }
    Ok(entries)
}

fn package_names<'a>(record: &'a Changeset, scope: Option<&str>, files: &[String]) -> Vec<&'a str> {
    if record.packages.is_empty() {
        vec![resolve_package(scope, files)]
    } else {
        record.packages.iter().map(String::as_str).collect()
    }
}
