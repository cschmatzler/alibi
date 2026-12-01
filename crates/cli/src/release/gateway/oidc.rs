use crate::release::environment;
use alibi_core::utils::{javascript::string_to_number, json};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

pub(super) fn token() -> Option<String> {
    if let Some(token) = environment("VERCEL_OIDC_TOKEN")
        && !expired(&token)?
    {
        return Some(token);
    }

    let directory = std::env::current_dir().ok()?;
    let project = linked_project(&directory)?;
    let data = data_directory()?;
    let cache = data
        .join("com.vercel.token")
        .join(format!("{project}.json"));
    let entry = read_json(&cache)?;
    let token = entry
        .get("token")?
        .as_str()
        .filter(|value| !value.is_empty())?;
    (!expired(token)?).then(|| token.to_owned())
}

fn expired(token: &str) -> Option<bool> {
    let (_, rest) = token.split_once('.')?;
    let (payload, signature) = rest.split_once('.')?;
    if signature.contains('.') {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = json::from_str(&String::from_utf8_lossy(&bytes)).ok()?;
    if claims.is_null() {
        return None;
    }
    let expiry = match claims.get("exp") {
        Some(Value::Number(value)) => json::number_as_f64(value),
        Some(Value::String(value)) => string_to_number(value),
        Some(Value::Bool(value)) => Some(f64::from(u8::from(*value))),
        Some(Value::Null) => Some(0.0),
        _ => None,
    };
    let now = std::time::UNIX_EPOCH.elapsed().ok()?.as_secs_f64() * 1_000.0;
    Some(expiry.is_some_and(|seconds| seconds * 1_000.0 < now.floor()))
}

fn linked_project(directory: &Path) -> Option<String> {
    let link = directory
        .ancestors()
        .take_while(|ancestor| ancestor.parent().is_some())
        .map(|ancestor| ancestor.join(".vercel"))
        .find(|path| path.exists())?;
    let project = read_json(&link.join("project.json"))?;
    let id = project
        .get("projectId")?
        .as_str()
        .filter(|id| !id.is_empty())?;
    let mut components = Path::new(id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(component)), None) if component == id => Some(id.to_owned()),
        _ => None,
    }
}

fn read_json(path: &Path) -> Option<Value> {
    json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn data_directory() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("XDG_DATA_HOME").filter(|dir| !dir.is_empty()) {
        return Some(override_dir.into());
    }
    match std::env::consts::OS {
        "macos" => Some(std::env::home_dir()?.join("Library/Application Support")),
        "linux" => Some(std::env::home_dir()?.join(".local/share")),
        "windows" => std::env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from),
        _ => None,
    }
}
