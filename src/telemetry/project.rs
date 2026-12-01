use alibi_core::utils::json::JsValue;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

const DATABASES: &[(&str, &str)] = &[
    ("pg", "postgresql"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("sqlite3", "sqlite"),
    ("better-sqlite3", "sqlite"),
    ("@prisma/client", "prisma"),
    ("mongoose", "mongodb"),
    ("mongodb", "mongodb"),
    ("drizzle-orm", "drizzle"),
];
const FRAMEWORKS: &[(&str, &str)] = &[
    ("next", "next"),
    ("nuxt", "nuxt"),
    ("react-router", "react-router"),
    ("astro", "astro"),
    ("@sveltejs/kit", "sveltekit"),
    ("solid-start", "solid-start"),
    ("tanstack-start", "tanstack-start"),
    ("hono", "hono"),
    ("express", "express"),
    ("elysia", "elysia"),
    ("expo", "expo"),
];
const CI_VARIABLES: &[&str] = &[
    "BUILD_ID",
    "BUILD_NUMBER",
    "CI",
    "CI_APP_ID",
    "CI_BUILD_ID",
    "CI_BUILD_NUMBER",
    "CI_NAME",
    "CONTINUOUS_INTEGRATION",
    "RUN_ID",
];

/// Project information used in Better Auth initialization telemetry.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectTelemetry {
    pub environment: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<TelemetryComponent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<TelemetryComponent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<TelemetryComponent>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryComponent {
    pub name: String,
    pub version: Value,
}

impl ProjectTelemetry {
    /// Detect project metadata in the current directory and process environment.
    pub async fn discover() -> Self {
        Self::discover_with(Path::new("."), |name| std::env::var(name).ok()).await
    }

    /// Detect project metadata with an explicit directory and environment lookup.
    pub async fn discover_with(directory: &Path, get: impl Fn(&str) -> Option<String>) -> Self {
        let manifest = read_manifest(directory).await.filter(truthy);
        Self {
            environment: environment(&get),
            package_manager: package_manager(get("npm_config_user_agent").as_deref()),
            database: package(directory, manifest.as_ref(), DATABASES).await,
            framework: package(directory, manifest.as_ref(), FRAMEWORKS).await,
        }
    }
}

pub(super) async fn read_manifest(directory: &Path) -> Option<Value> {
    let bytes = tokio::fs::read(directory.join("package.json")).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn is_test(get: &impl Fn(&str) -> Option<String>) -> bool {
    get("NODE_ENV").as_deref() == Some("test")
        || get("TEST").is_some_and(|value| !value.is_empty() && value != "false")
}

fn environment(get: &impl Fn(&str) -> Option<String>) -> &'static str {
    if get("NODE_ENV").as_deref() == Some("production") {
        "production"
    } else if get("CI").as_deref() != Some("false")
        && CI_VARIABLES.iter().any(|name| get(name).is_some())
    {
        "ci"
    } else if is_test(get) {
        "test"
    } else {
        "development"
    }
}

fn package_manager(user_agent: Option<&str>) -> Option<TelemetryComponent> {
    let specifier = user_agent
        .filter(|value| !value.is_empty())?
        .split(' ')
        .next()?;
    let (name, version) = specifier.rsplit_once('/').unwrap_or(("", specifier));
    Some(TelemetryComponent {
        name: if name == "npminstall" { "cnpm" } else { name }.to_owned(),
        version: Value::String(version.to_owned()),
    })
}

async fn package(
    directory: &Path,
    manifest: Option<&Value>,
    candidates: &[(&str, &str)],
) -> Option<TelemetryComponent> {
    for &(module, name) in candidates {
        let version = match manifest {
            Some(manifest) => ["dependencies", "devDependencies", "peerDependencies"]
                .into_iter()
                .filter_map(|kind| manifest.get(kind)?.get(module))
                .find(|version| truthy(version))
                .cloned(),
            None => read_manifest(&directory.join("node_modules").join(module))
                .await
                .and_then(|manifest| {
                    manifest
                        .get("version")
                        .filter(|version| truthy(version))
                        .cloned()
                }),
        };
        if let Some(version) = version {
            return Some(TelemetryComponent {
                name: name.to_owned(),
                version,
            });
        }
    }
    None
}

fn truthy(value: &Value) -> bool {
    JsValue::from(value.clone()).is_truthy()
}
