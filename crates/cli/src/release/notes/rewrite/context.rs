use super::super::input::{self, ChangeType};
use crate::release::schema_error::{Issues, Path as IssuePath, invalid_type, object_keys};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

const MAX_BATCH_ENTRIES: usize = 16;
const MAX_BATCH_CHARACTERS: usize = 60_000;
const MAX_CONTEXT_CHARACTERS: usize = 500_000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Entry {
    pub(super) title: String,
    pub(super) changeset_description: Option<String>,
    pub(super) pr_number: Option<u64>,
    package_names: Vec<String>,
    pub(super) change_type: ChangeType,
}

pub(super) type Context = IndexMap<String, Entry>;

pub(super) fn read(resolved: &Path, display: &Path) -> Result<Context, String> {
    let source = std::fs::read(resolved).map_err(|error| error.to_string())?;
    let input = crate::release::parse_json(&String::from_utf8_lossy(&source))?;
    let root = IssuePath::default();
    let Some(object) = input.as_object() else {
        return Err(format!(
            "Invalid release rewrite context {}\n✖ {}",
            display.display(),
            invalid_type("record", Some(&input)),
        ));
    };
    let keys = object_keys(object);
    for key in &keys {
        let mut issues = Issues::default();
        let key_value = Value::String((*key).to_owned());
        input::validate_rewrite_key(&mut issues, &root, Some(&key_value));
        issues
            .finish()
            .map_err(|error| format!("Invalid release rewrite key {key}\n{error}"))?;
    }

    let mut issues = Issues::default();
    for key in &keys {
        validate_entry(&mut issues, &root.field(key), object.get(*key));
    }
    let explain = |error| {
        format!(
            "Invalid release rewrite context {}\n{error}",
            display.display()
        )
    };
    issues.finish().map_err(explain)?;
    match keys.len() {
        0 => return Err(explain("✖ must contain at least one release entry".into())),
        1..=250 => (),
        _ => {
            return Err(explain(
                "✖ cannot contain more than 250 release entries".into(),
            ));
        }
    }
    keys.into_iter()
        .map(|key| {
            let value = object
                .get(key)
                .cloned()
                .ok_or_else(|| format!("Release rewrite context {key} is missing"))?;
            let entry = alibi_core::utils::json::from_value(value.into())
                .map_err(|error| error.to_string())?;
            Ok((key.to_owned(), entry))
        })
        .collect()
}

fn validate_entry(issues: &mut Issues, path: &IssuePath, value: Option<&Value>) {
    let names = [
        "title",
        "changesetDescription",
        "prNumber",
        "packageNames",
        "changeType",
    ];
    let Some(entry) = issues.object(path, value, &names) else {
        return;
    };
    if let Some(title) = input::nonempty_text(issues, &path.field("title"), entry.get("title")) {
        input::max_text_length(issues, &path.field("title"), title, 500);
    }
    let description = entry.get("changesetDescription");
    if !matches!(description, Some(Value::Null))
        && let Some(description) = issues.string(&path.field("changesetDescription"), description)
    {
        input::max_text_length(
            issues,
            &path.field("changesetDescription"),
            description,
            20_000,
        );
    }
    input::validate_pr_number(issues, &path.field("prNumber"), entry.get("prNumber"));
    let packages = entry.get("packageNames");
    let package_path = path.field("packageNames");
    if let Some(packages) = packages.and_then(Value::as_array) {
        if packages.is_empty() {
            issues.push(&package_path, "Too small: expected array to have >=1 items");
        } else if packages.len() > 50 {
            issues.push(&package_path, "Too big: expected array to have <=50 items");
        }
        for (index, package) in packages.iter().enumerate() {
            _ = input::nonempty_text(issues, &package_path.index(index), Some(package));
        }
    } else {
        issues.push(&package_path, invalid_type("array", packages));
    }
    if !matches!(
        entry.get("changeType").and_then(Value::as_str),
        Some("breaking" | "feat" | "fix")
    ) {
        issues.push(
            &path.field("changeType"),
            "Invalid option: expected one of \"breaking\"|\"feat\"|\"fix\"",
        );
    }
}

pub(super) fn batches(context: &Context) -> Result<Vec<IndexMap<&str, &Entry>>, String> {
    let characters = |json: String| json.encode_utf16().count();
    let encode_error = |error: serde_json::Error| error.to_string();
    if characters(serde_json::to_string(context).map_err(encode_error)?) > MAX_CONTEXT_CHARACTERS {
        return Err(format!(
            "Release rewrite context exceeds {MAX_CONTEXT_CHARACTERS} characters"
        ));
    }
    let mut batches = Vec::new();
    let mut batch = IndexMap::new();
    let mut count = 2;
    for (id, value) in context {
        let entry = IndexMap::from([(id.as_str(), value)]);
        let size = characters(serde_json::to_string(&entry).map_err(encode_error)?);
        if size + 2 > MAX_BATCH_CHARACTERS {
            return Err(format!(
                "Release rewrite entry {id} exceeds {MAX_BATCH_CHARACTERS} characters"
            ));
        }
        if !batch.is_empty()
            && (batch.len() >= MAX_BATCH_ENTRIES || count + size > MAX_BATCH_CHARACTERS)
        {
            batches.push(std::mem::take(&mut batch));
            count = 2;
        }
        _ = batch.insert(id.as_str(), value);
        count += size;
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    Ok(batches)
}
