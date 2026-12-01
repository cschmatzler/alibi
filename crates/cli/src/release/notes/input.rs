use super::super::schema_error::{Issues, Path as IssuePath, invalid_type, object_keys};
use super::markdown::trim;
use semver::Version;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Manifest {
    pub repository: String,
    #[serde(deserialize_with = "strict_version")]
    pub version: Version,
    #[serde(rename = "commitRef")]
    _commit_ref: String,
    pub entries: Vec<Entry>,
    pub previous_tag: String,
    pub package_metadata: BTreeMap<String, PackageMetadata>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Entry {
    #[serde(rename = "id")]
    _id: String,
    pub rewrite_key: String,
    pub title: String,
    #[serde(deserialize_with = "nullable")]
    pub changeset_description: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub pr_number: Option<f64>,
    pub author: String,
    pub commit_authors: Vec<String>,
    pub domain: String,
    pub package_name: String,
    pub change_type: ChangeType,
    #[serde(rename = "breaking")]
    _breaking: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ChangeType {
    Breaking,
    Feat,
    Fix,
}

impl ChangeType {
    pub(super) const fn heading(self) -> &'static str {
        match self {
            Self::Breaking => "### ❗ Breaking Changes",
            Self::Feat => "### Features",
            Self::Fix => "### Bug Fixes",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct PackageMetadata {
    pub new_package: bool,
    pub reference_label: ReferenceLabel,
    pub reference_url: String,
}

#[derive(Deserialize)]
pub(super) enum ReferenceLabel {
    #[serde(rename = "CHANGELOG")]
    Changelog,
    #[serde(rename = "README")]
    Readme,
}

impl ReferenceLabel {
    pub(super) const fn link_text(&self) -> (&'static str, &'static str) {
        match self {
            Self::Changelog => ("CHANGELOG", "For detailed changes, see"),
            Self::Readme => ("README", "For package details, see"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rewrites {
    pub rewrites: Vec<Rewrite>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rewrite {
    pub id: String,
    pub title: String,
    #[serde(deserialize_with = "nullable")]
    pub migration: Option<String>,
}

pub(super) fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

fn strict_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Version, D::Error> {
    let value = String::deserialize(deserializer)?;
    super::super::strict_version(&value)
        .ok_or_else(|| serde::de::Error::custom("must be a strict semantic version"))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

pub(super) fn read_manifest(path: &Path) -> Result<Manifest, String> {
    let manifest = read_json(path).and_then(|mut input| {
        validate_manifest(&input)?;
        if let Some(metadata) = input
            .get_mut("packageMetadata")
            .and_then(Value::as_object_mut)
        {
            _ = metadata.remove("__proto__");
        }
        let mut manifest: Manifest =
            serde_json::from_value(input).map_err(|error| error.to_string())?;
        for metadata in manifest.package_metadata.values_mut() {
            metadata.reference_url = trim(&metadata.reference_url).replace(['\t', '\n', '\r'], "");
        }
        Ok(manifest)
    });
    manifest.map_err(|error| format!("Invalid release manifest {}\n{error}", path.display()))
}

fn validate_manifest(input: &Value) -> Result<(), String> {
    let root = IssuePath::default();
    let mut issues = Issues::default();
    let Some(manifest) = issues.object(
        &root,
        Some(input),
        &[
            "repository",
            "version",
            "commitRef",
            "entries",
            "previousTag",
            "packageMetadata",
        ],
    ) else {
        return issues.finish();
    };
    let path = root.field("repository");
    if let Some(repository) = issues.string(&path, manifest.get("repository"))
        && !repository.split_once('/').is_some_and(|(owner, repo)| {
            !owner.is_empty() && !repo.is_empty() && !repo.contains('/')
        })
    {
        issues.push(
            &path,
            r"Invalid string: must match pattern /^[^/]+\/[^/]+$/",
        );
    }
    let path = root.field("version");
    if let Some(version) = issues.string(&path, manifest.get("version"))
        && super::super::strict_version(version).is_none()
    {
        issues.push(&path, "must be a strict semantic version");
    }
    _ = nonempty_text(
        &mut issues,
        &root.field("commitRef"),
        manifest.get("commitRef"),
    );
    let path = root.field("entries");
    let value = manifest.get("entries");
    if let Some(entries) = value.and_then(Value::as_array) {
        if entries.is_empty() {
            issues.push(&path, "Too small: expected array to have >=1 items");
        }
        for (index, entry) in entries.iter().enumerate() {
            validate_entry(&mut issues, &path.index(index), entry);
        }
    } else {
        issues.push(&path, invalid_type("array", value));
    }
    _ = nonempty_text(
        &mut issues,
        &root.field("previousTag"),
        manifest.get("previousTag"),
    );
    validate_package_metadata(
        &mut issues,
        &root.field("packageMetadata"),
        manifest.get("packageMetadata"),
    );
    issues.finish()
}

fn validate_entry(issues: &mut Issues, path: &IssuePath, value: &Value) {
    const FIELDS: &[&str] = &[
        "id",
        "rewriteKey",
        "title",
        "changesetDescription",
        "prNumber",
        "author",
        "commitAuthors",
        "domain",
        "packageName",
        "changeType",
        "breaking",
    ];
    let Some(entry) = issues.object(path, Some(value), FIELDS) else {
        return;
    };
    for &field in FIELDS {
        let path = path.field(field);
        let value = entry.get(field);
        match field {
            "rewriteKey" => validate_rewrite_key(issues, &path, value),
            "title" => {
                if let Some(text) = nonempty_text(issues, &path, value) {
                    max_text_length(issues, &path, text, 500);
                }
            }
            "changesetDescription" => {
                if !matches!(value, Some(Value::Null))
                    && let Some(text) = issues.string(&path, value)
                {
                    max_text_length(issues, &path, text, 20_000);
                }
            }
            "prNumber" => validate_pr_number(issues, &path, value),
            "commitAuthors" => {
                if let Some(authors) = value.and_then(Value::as_array) {
                    for (index, author) in authors.iter().enumerate() {
                        _ = nonempty_text(issues, &path.index(index), Some(author));
                    }
                } else {
                    issues.push(&path, invalid_type("array", value));
                }
            }
            "changeType" => {
                if !matches!(
                    value.and_then(Value::as_str),
                    Some("breaking" | "feat" | "fix")
                ) {
                    issues.push(
                        &path,
                        r#"Invalid option: expected one of "breaking"|"feat"|"fix""#,
                    );
                }
            }
            "breaking" => validate_boolean(issues, &path, value),
            _ => {
                _ = nonempty_text(issues, &path, value);
            }
        }
    }
}

fn validate_package_metadata(issues: &mut Issues, path: &IssuePath, value: Option<&Value>) {
    let Some(metadata) = value.and_then(Value::as_object) else {
        issues.push(path, invalid_type("record", value));
        return;
    };
    for name in object_keys(metadata) {
        if name == "__proto__" {
            continue;
        }
        let path = path.field(name);
        if name.is_empty() {
            issues.push(&path, "Invalid key in record");
            continue;
        }
        let Some(package) = issues.object(
            &path,
            metadata.get(name),
            &["newPackage", "referenceLabel", "referenceUrl"],
        ) else {
            continue;
        };
        validate_boolean(issues, &path.field("newPackage"), package.get("newPackage"));
        if !matches!(
            package.get("referenceLabel").and_then(Value::as_str),
            Some("CHANGELOG" | "README")
        ) {
            issues.push(
                &path.field("referenceLabel"),
                r#"Invalid option: expected one of "CHANGELOG"|"README""#,
            );
        }
        let path = path.field("referenceUrl");
        if let Some(text) = issues.string(&path, package.get("referenceUrl")) {
            validate_reference_url(issues, &path, text);
        }
    }
}

fn validate_reference_url(issues: &mut Issues, path: &IssuePath, text: &str) {
    let Ok(url) = url::Url::parse(trim(text)) else {
        issues.push(path, "Invalid URL");
        return;
    };
    if url.host_str() != Some("github.com") {
        issues.push(path, "Invalid URL");
    }
    if url.scheme() != "https" {
        issues.push(path, "Invalid URL");
    }
}

fn validate_pr_number(issues: &mut Issues, path: &IssuePath, value: Option<&Value>) {
    if matches!(value, Some(Value::Null)) {
        return;
    }
    let Some(number) = value.and_then(Value::as_f64) else {
        issues.push(path, invalid_type("number", value));
        return;
    };
    if number.fract() != 0.0 {
        issues.push(path, invalid_type("int", value));
        return;
    }
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    if number > MAX_SAFE_INTEGER {
        issues.push(path, "Too big: expected int to be <=9007199254740991");
    }
    if number < -MAX_SAFE_INTEGER {
        issues.push(path, "Too small: expected int to be >=-9007199254740991");
    }
    if number <= 0.0 {
        issues.push(path, "Too small: expected number to be >0");
    }
}

fn nonempty_text<'a>(
    issues: &mut Issues,
    path: &IssuePath,
    value: Option<&'a Value>,
) -> Option<&'a str> {
    let text = issues.string(path, value)?;
    if text.is_empty() {
        issues.push(path, "Too small: expected string to have >=1 characters");
    }
    Some(text)
}

fn max_text_length(issues: &mut Issues, path: &IssuePath, text: &str, limit: usize) {
    if text.chars().count() > limit {
        issues.push(
            path,
            format!("Too big: expected string to have <={limit} characters"),
        );
    }
}

fn validate_boolean(issues: &mut Issues, path: &IssuePath, value: Option<&Value>) {
    if !matches!(value, Some(Value::Bool(_))) {
        issues.push(path, invalid_type("boolean", value));
    }
}

pub(super) fn read_rewrites(path: &Path) -> Result<Rewrites, String> {
    let rewrites = read_json(path).and_then(|input| {
        validate_rewrites(&input)?;
        serde_json::from_value(input).map_err(|error| error.to_string())
    });
    rewrites
        .map_err(|error| format!("AI rewrite output must contain a valid rewrites array\n{error}"))
}

fn validate_rewrites(input: &Value) -> Result<(), String> {
    let root = IssuePath::default();
    let mut issues = Issues::default();
    let Some(object) = issues.object(&root, Some(input), &["rewrites"]) else {
        return issues.finish();
    };
    let path = root.field("rewrites");
    let field = object.get("rewrites");
    if let Some(rows) = field.and_then(Value::as_array) {
        if rows.len() > 250 {
            issues.push(&path, "Too big: expected array to have <=250 items");
        }
        for (index, row) in rows.iter().enumerate() {
            let path = path.index(index);
            let Some(rewrite) = issues.object(&path, Some(row), &["id", "title", "migration"])
            else {
                continue;
            };
            validate_rewrite_key(&mut issues, &path.field("id"), rewrite.get("id"));
            _ = issues.string(&path.field("title"), rewrite.get("title"));
            let migration = rewrite.get("migration");
            if !matches!(migration, Some(Value::Null)) {
                _ = issues.string(&path.field("migration"), migration);
            }
        }
    } else {
        issues.push(&path, invalid_type("array", field));
    }
    issues.finish()
}

fn validate_rewrite_key(issues: &mut Issues, path: &IssuePath, value: Option<&Value>) {
    if matches!(
        nonempty_text(issues, path, value),
        Some("__proto__" | "constructor" | "prototype")
    ) {
        issues.push(path, "must not be a prototype property");
    }
}

pub(super) fn valid_pr_number(number: f64) -> bool {
    number.fract() == 0.0 && (1.0..=9_007_199_254_740_991.0).contains(&number)
}
