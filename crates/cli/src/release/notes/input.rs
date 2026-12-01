use super::super::schema_error;
use semver::Version;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Manifest {
    pub repository: String,
    #[serde(deserialize_with = "strict_version")]
    pub version: Version,
    commit_ref: String,
    pub entries: Vec<Entry>,
    pub previous_tag: String,
    pub package_metadata: BTreeMap<String, PackageMetadata>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Entry {
    id: String,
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

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

pub(super) fn read_manifest(path: &Path) -> Result<Manifest, String> {
    let manifest = read_json(path).and_then(|input: serde_json::Value| {
        if input
            .get("version")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|version| super::super::strict_version(version).is_none())
        {
            return Err("✖ must be a strict semantic version\n  → at version".into());
        }
        let manifest = serde_json::from_value(input).map_err(|error| error.to_string())?;
        validate_manifest(&manifest)?;
        Ok(manifest)
    });
    manifest.map_err(|error| format!("Invalid release manifest {}\n{error}", path.display()))
}

fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    if !manifest
        .repository
        .split_once('/')
        .is_some_and(|(owner, repo)| !owner.is_empty() && !repo.is_empty() && !repo.contains('/'))
    {
        return Err("repository must contain an owner and repository name".into());
    }
    if manifest.commit_ref.is_empty()
        || manifest.previous_tag.is_empty()
        || manifest.entries.is_empty()
    {
        return Err("commitRef, previousTag and entries must be nonempty".into());
    }
    for (index, entry) in manifest.entries.iter().enumerate() {
        if [
            entry.id.as_str(),
            entry.title.as_str(),
            entry.author.as_str(),
            entry.domain.as_str(),
            entry.package_name.as_str(),
        ]
        .into_iter()
        .any(str::is_empty)
            || entry.commit_authors.iter().any(String::is_empty)
        {
            return Err(format!("entries[{index}] has an empty field"));
        }
        if !valid_rewrite_key(&entry.rewrite_key) {
            return Err(format!(
                "entries[{index}].rewriteKey must be nonempty and must not be a prototype property"
            ));
        }
        if entry.title.encode_utf16().count() > 500
            || entry
                .changeset_description
                .as_ref()
                .is_some_and(|description| description.encode_utf16().count() > 20_000)
        {
            return Err(format!(
                "entries[{index}] exceeds the title or changeset description length limit"
            ));
        }
        if entry
            .pr_number
            .is_some_and(|number| !valid_pr_number(number))
        {
            return Err(format!(
                "entries[{index}].prNumber must be a positive safe integer or null"
            ));
        }
    }
    for (name, metadata) in &manifest.package_metadata {
        if name.is_empty()
            || !url::Url::parse(&metadata.reference_url)
                .is_ok_and(|url| url.scheme() == "https" && url.host_str() == Some("github.com"))
        {
            return Err(format!(
                "packageMetadata[{name}] must have a name and a GitHub HTTPS reference URL"
            ));
        }
    }
    Ok(())
}

pub(super) fn read_rewrites(path: &Path) -> Result<Rewrites, String> {
    let rewrites = read_json(path).and_then(|input: serde_json::Value| {
        validate_rewrites(&input)?;
        serde_json::from_value(input).map_err(|error| error.to_string())
    });
    rewrites
        .map_err(|error| format!("AI rewrite output must contain a valid rewrites array\n{error}"))
}

fn validate_rewrites(input: &serde_json::Value) -> Result<(), String> {
    use serde_json::Value;

    let Some(object) = input.as_object() else {
        return Err(format!(
            "✖ {}",
            schema_error::invalid_type("object", Some(input))
        ));
    };
    let mut issues = Vec::new();
    if let Some(message) = extra_rewrite_keys(object, &["rewrites"]) {
        issues.push((0, message, String::new()));
    }
    let field = object.get("rewrites");
    if let Some(rows) = field.and_then(Value::as_array) {
        if rows.len() > 250 {
            issues.push((
                1,
                "Too big: expected array to have <=250 items".into(),
                "rewrites".into(),
            ));
        }
        for (index, row) in rows.iter().enumerate() {
            let path = format!("rewrites[{index}]");
            let Some(rewrite) = row.as_object() else {
                issues.push((2, schema_error::invalid_type("object", Some(row)), path));
                continue;
            };
            if let Some(message) = extra_rewrite_keys(rewrite, &["id", "title", "migration"]) {
                issues.push((2, message, path.clone()));
            }
            for name in ["id", "title", "migration"] {
                let value = rewrite.get(name);
                let message = match value {
                    Some(Value::String(value)) if name == "id" && value.is_empty() => {
                        Some("Too small: expected string to have >=1 characters".into())
                    }
                    Some(Value::String(value)) if name == "id" && !valid_rewrite_key(value) => {
                        Some("must not be a prototype property".into())
                    }
                    Some(Value::String(_)) => None,
                    Some(Value::Null) if name == "migration" => None,
                    _ => Some(schema_error::invalid_type("string", value)),
                };
                if let Some(message) = message {
                    issues.push((3, message, format!("{path}.{name}")));
                }
            }
        }
    } else {
        issues.push((
            1,
            schema_error::invalid_type("array", field),
            "rewrites".into(),
        ));
    }
    if issues.is_empty() {
        return Ok(());
    }
    issues.sort_by_key(|(depth, _, _)| *depth);
    let lines = issues
        .into_iter()
        .map(|(_, issue, path)| {
            if path.is_empty() {
                format!("✖ {issue}")
            } else {
                format!("✖ {issue}\n  → at {path}")
            }
        })
        .collect::<Vec<_>>();
    Err(lines.join("\n"))
}

fn extra_rewrite_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    fields: &[&str],
) -> Option<String> {
    let mut names: Vec<_> = object
        .keys()
        .filter(|name| !fields.contains(&name.as_str()))
        .collect();
    names.sort_by_cached_key(|name| {
        alibi_core::utils::json::array_index(name.as_str()).unwrap_or(u32::MAX)
    });
    let label = match names.len() {
        0 => return None,
        1 => "key",
        _ => "keys",
    };
    let values = names
        .into_iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>();
    Some(format!("Unrecognized {label}: {}", values.join(", ")))
}

fn valid_rewrite_key(key: &str) -> bool {
    !key.is_empty() && !matches!(key, "__proto__" | "constructor" | "prototype")
}

pub(super) fn valid_pr_number(number: f64) -> bool {
    number.fract() == 0.0 && (1.0..=9_007_199_254_740_991.0).contains(&number)
}
