use alibi::telemetry::{
    BetterAuthTelemetry, BetterAuthTelemetryEvent, BetterAuthTelemetryOptions,
    BetterAuthTelemetryTracker, JavaScriptRuntime, ProjectTelemetry, RuntimeTelemetry,
    SystemTelemetry, TelemetryEvent, get_telemetry_auth_config,
};
use alibi::{AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, Method},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

fn uses_fixture_project(id: &str) -> bool {
    // The managed Rust process runs from the repository root.
    let expected = Sha256::digest("https://explicit.telemetry-parity.testalibi");
    id == STANDARD.encode(expected)
}

#[derive(Default)]
struct Captured(Mutex<Vec<Value>>);

#[async_trait::async_trait]
impl BetterAuthTelemetryTracker for Captured {
    async fn track(&self, event: BetterAuthTelemetryEvent) -> AuthResult<()> {
        let event_type = &event.event.event_type;
        let mut observed = json!({
            "type": event_type,
            "anonymousIdMatchesProject": uses_fixture_project(&event.anonymous_id),
        });
        if event_type != "init" {
            observed["payload"] = event.event.payload;
        }
        self.0
            .lock()
            .map_err(|_| AuthError::internal("Telemetry fixture receipts poisoned"))?
            .push(observed);
        if event_type == "first" {
            return Err(AuthError::internal("synthetic delivery failure"));
        }
        Ok(())
    }
}

pub(crate) fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/auth/__test/telemetry", get(probe))
        .route("/api/auth/__test/telemetry/projects", get(project_fixture))
        .route("/api/auth/__test/telemetry/auth-config", get(auth_config_fixture))
        .route(
            "/api/auth/__test/telemetry/fingerprints",
            get(fingerprint_fixture),
        )
        .route("/api/auth/__test/telemetry/vendors", get(vendor_fixture))
        .route("/api/auth/__test/telemetry/runtime", get(runtime_fixture))
        .route("/api/auth/__test/telemetry/system", get(system_fixture))
        .route(
            "/api/auth/__test/telemetry/containers",
            get(container_fixture),
        )
}

#[derive(serde::Deserialize)]
struct TransportQuery {
    transport: Option<String>,
}

async fn probe(Query(query): Query<TransportQuery>) -> AuthResult<Json<Value>> {
    if query.transport.as_deref() == Some("http") {
        return transport_probe().await;
    }
    let mut outcomes = Vec::new();
    for (label, enabled, skip_test_check, flag, test) in [
        ("disabled", false, false, "0", "false"),
        ("test", true, false, "0", "0"),
        ("explicit", true, false, "false", "false"),
        ("environment", false, false, "1", "false"),
        ("skip-test", false, true, "1", "true"),
    ] {
        let receipts = Arc::new(Captured::default());
        let telemetry = BetterAuthTelemetry::create_with_environment(
            BetterAuthTelemetryOptions {
                enabled,
                debug: true,
                base_url: Some(format!("https://{label}.telemetry-parity.test")),
                project_name: None,
                skip_test_check,
            },
            Some(receipts.clone()),
            json!({}),
            |name| match name {
                "BETTER_AUTH_TELEMETRY" => Some(flag.into()),
                "TEST" => Some(test.into()),
                _ => None,
            },
        )
        .await;
        telemetry
            .publish(TelemetryEvent::new("first", json!({ "count": 1 })))
            .await;
        telemetry
            .publish(TelemetryEvent::new("next", json!({ "count": 2 })))
            .await;
        let events = std::mem::take(
            &mut *receipts
                .0
                .lock()
                .map_err(|_| AuthError::internal("Telemetry fixture receipts poisoned"))?,
        );
        outcomes.push(json!({ "label": label, "events": events }));
    }
    Ok(Json(json!(outcomes)))
}

async fn transport_probe() -> AuthResult<Json<Value>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let endpoint = format!(
        "http://{}/",
        listener
            .local_addr()
            .map_err(|error| AuthError::internal(error.to_string()))?
    );
    let (send, mut receipts) = tokio::sync::mpsc::unbounded_channel();
    let routes = Router::new().route("/", post(move |method: Method, headers: HeaderMap, Json(event): Json<Value>| async move {
        let event_type = &event["type"];
        let observation = json!({
            "method": method.as_str(),
            "contentType": headers.get("content-type").and_then(|value| value.to_str().ok()),
            "type": event_type,
            "anonymousIdMatchesProject": event["anonymousId"].as_str().is_some_and(uses_fixture_project),
            "payload": if event_type == "init" { Value::Null } else { event["payload"].clone() },
        });
        _ = send.send(observation);
        Json(json!({ "accepted": true }))
    }));
    let task = tokio::spawn(async move { axum::serve(listener, routes).await });
    let result = observe_transport(&endpoint, &mut receipts).await;
    task.abort();
    result.map(Json)
}

async fn observe_transport(
    endpoint: &str,
    receipts: &mut tokio::sync::mpsc::UnboundedReceiver<Value>,
) -> AuthResult<Value> {
    let options = BetterAuthTelemetryOptions {
        enabled: true,
        base_url: Some("https://explicit.telemetry-parity.test".into()),
        ..Default::default()
    };
    let get = |name: &str| (name == "BETTER_AUTH_TELEMETRY_ENDPOINT").then(|| endpoint.to_owned());
    let telemetry =
        BetterAuthTelemetry::create_with_environment(options.clone(), None, json!({}), get).await;
    telemetry
        .publish(TelemetryEvent::new("delivery", json!({ "count": 3 })))
        .await;
    let mut observed = Vec::new();
    let delivery = tokio::time::timeout(std::time::Duration::from_secs(8), async {
        for _ in 0..2 {
            observed.push(
                receipts
                    .recv()
                    .await
                    .ok_or_else(|| AuthError::internal("Telemetry receiver closed"))?,
            );
        }
        Ok::<(), AuthError>(())
    })
    .await;
    if let Ok(delivery) = delivery {
        delivery?;
    }
    let debug = BetterAuthTelemetry::create_with_environment(
        BetterAuthTelemetryOptions {
            debug: true,
            ..options
        },
        None,
        json!({}),
        get,
    )
    .await;
    debug
        .publish(TelemetryEvent::new("debug", json!({ "count": 4 })))
        .await;
    while let Ok(receipt) = receipts.try_recv() {
        observed.push(receipt);
    }
    observed.sort_by(|left, right| left["type"].as_str().cmp(&right["type"].as_str()));
    Ok(json!(observed))
}

#[derive(Default)]
struct ProjectReceipt(Mutex<Option<String>>);

#[async_trait::async_trait]
impl BetterAuthTelemetryTracker for ProjectReceipt {
    async fn track(&self, event: BetterAuthTelemetryEvent) -> AuthResult<()> {
        if event.event.event_type == "probe" {
            *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(event.anonymous_id);
        }
        Ok(())
    }
}

async fn identify(base_url: Option<&str>) -> AuthResult<String> {
    let tracker = Arc::new(ProjectReceipt::default());
    let telemetry = BetterAuthTelemetry::create_with_environment(
        BetterAuthTelemetryOptions {
            enabled: true,
            base_url: base_url.map(str::to_owned),
            skip_test_check: true,
            ..Default::default()
        },
        Some(tracker.clone()),
        json!({}),
        |_| None,
    )
    .await;
    telemetry
        .publish(TelemetryEvent::new("probe", json!({})))
        .await;
    let id = tracker
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    id.ok_or_else(|| AuthError::internal("Missing telemetry project ID"))
}

pub(crate) async fn project_process(mode: &str) -> AuthResult<Value> {
    let base = Some("https://explicit.telemetry-parity.test");
    match mode {
        "concurrent" => {
            let (first, second) = tokio::try_join!(
                identify(base),
                identify(Some("https://parallel.telemetry-parity.test")),
            )?;
            let later = identify(Some("https://later.telemetry-parity.test")).await?;
            Ok(json!({
                "first": first,
                "second": second,
                "reusedSettledId": later == first || later == second,
            }))
        }
        "named" => Ok(json!({ "id": identify(None).await? })),
        "url" => Ok(json!({ "id": identify(base).await? })),
        "random" => {
            let id = identify(None).await?;
            Ok(json!({
                "alphanumeric32": id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                "reused": id == identify(base).await?,
            }))
        }
        _ => Err(AuthError::internal("Unknown telemetry project probe")),
    }
}

async fn project_fixture() -> AuthResult<Json<Value>> {
    let root =
        std::env::temp_dir().join(format!("alibi-telemetry-project-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&root)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let result = observe_projects(&root).await;
    _ = tokio::fs::remove_dir_all(&root).await;
    result.map(Json)
}

async fn observe_projects(root: &std::path::Path) -> AuthResult<Value> {
    use tokio::{fs, process::Command};

    let named = root.join("named");
    fs::create_dir(&named)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    fs::write(
        named.join("package.json"),
        r#"{"name":"telemetry-parity-app"}"#,
    )
    .await
    .map_err(|error| AuthError::internal(error.to_string()))?;
    let program =
        std::env::current_exe().map_err(|error| AuthError::internal(error.to_string()))?;
    let run = async |cwd: &std::path::Path, mode: &str| -> AuthResult<Value> {
        let output = Command::new(&program)
            .args(["--telemetry-project-probe", mode])
            .current_dir(cwd)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if !output.status.success() {
            return Err(AuthError::internal("Alibi telemetry project probe failed"));
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    Ok(json!({
        "concurrent": run(&named, "concurrent").await?,
        "named": run(&named, "named").await?,
        "url": run(root, "url").await?,
        "random": run(root, "random").await?,
    }))
}

#[derive(Deserialize)]
struct FingerprintCase {
    label: String,
    manifest: Option<Value>,
    #[serde(default)]
    installed: std::collections::BTreeMap<String, String>,
    env: std::collections::BTreeMap<String, String>,
}

async fn fingerprint_fixture() -> AuthResult<Json<Value>> {
    let root = std::env::temp_dir().join(format!(
        "alibi-telemetry-fingerprints-{}",
        uuid::Uuid::new_v4()
    ));
    tokio::fs::create_dir(&root)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let result = observe_fingerprints(&root).await;
    _ = tokio::fs::remove_dir_all(&root).await;
    result.map(Json)
}

async fn observe_fingerprints(root: &std::path::Path) -> AuthResult<Value> {
    use tokio::fs;

    let fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/telemetry-project-fingerprints.json"
    ));
    let cases: Vec<FingerprintCase> = serde_json::from_str(fixture)?;
    let io_error = |error: std::io::Error| AuthError::internal(error.to_string());
    let mut results = serde_json::Map::new();
    for case in cases {
        let directory = root.join(&case.label);
        fs::create_dir(&directory).await.map_err(io_error)?;
        if let Some(manifest) = case.manifest {
            fs::write(
                directory.join("package.json"),
                serde_json::to_vec(&manifest)?,
            )
            .await
            .map_err(io_error)?;
        }
        for (module, version) in case.installed {
            let package = directory.join("node_modules").join(module);
            fs::create_dir_all(&package).await.map_err(io_error)?;
            fs::write(
                package.join("package.json"),
                serde_json::to_vec(&json!({ "version": version }))?,
            )
            .await
            .map_err(io_error)?;
        }
        let detected =
            ProjectTelemetry::discover_with(&directory, |name| case.env.get(name).cloned()).await;
        _ = results.insert(case.label, serde_json::to_value(detected)?);
    }
    Ok(Value::Object(results))
}

#[derive(Deserialize)]
struct VendorCase {
    label: String,
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    workerd: bool,
}

async fn vendor_fixture() -> AuthResult<Json<Value>> {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/telemetry-deployment-vendors.json"
    ));
    let cases: Vec<VendorCase> = serde_json::from_str(source)?;
    let results = cases
        .into_iter()
        .map(|case| {
            let vendor = alibi::telemetry::deployment_vendor_with(case.workerd, |name| {
                case.env.get(name).cloned()
            });
            (case.label, json!(vendor))
        })
        .collect();
    Ok(Json(Value::Object(results)))
}

#[derive(Deserialize)]
struct ContainerCase {
    label: String,
    platform: Option<String>,
    release: Option<String>,
    version: Option<String>,
    cgroup: Option<String>,
    #[serde(default)]
    dockerenv: bool,
    #[serde(default)]
    containerenv: bool,
}

async fn container_fixture() -> AuthResult<Json<Value>> {
    let root = std::env::temp_dir().join(format!(
        "alibi-telemetry-containers-{}",
        uuid::Uuid::new_v4()
    ));
    let result = observe_containers(&root).await;
    _ = tokio::fs::remove_dir_all(&root).await;
    result.map(Json)
}

async fn observe_containers(root: &std::path::Path) -> AuthResult<Value> {
    use tokio::fs;

    let cases: Vec<ContainerCase> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/telemetry-container-detection.json"
    )))?;
    let io_error = |error: std::io::Error| AuthError::internal(error.to_string());
    let mut results = serde_json::Map::new();
    for case in cases {
        let directory = root.join(&case.label);
        fs::create_dir_all(directory.join("proc/self"))
            .await
            .map_err(io_error)?;
        fs::create_dir_all(directory.join("run"))
            .await
            .map_err(io_error)?;
        for (file, contents) in [
            ("proc/version", case.version.as_deref()),
            ("proc/self/cgroup", case.cgroup.as_deref()),
            (".dockerenv", case.dockerenv.then_some("")),
            ("run/.containerenv", case.containerenv.then_some("")),
        ] {
            if let Some(contents) = contents {
                fs::write(directory.join(file), contents)
                    .await
                    .map_err(io_error)?;
            }
        }
        let detected = alibi::telemetry::ContainerTelemetry::discover_at(
            &directory,
            case.platform.as_deref().unwrap_or("linux"),
            case.release.as_deref().unwrap_or_default(),
        )
        .await;
        _ = results.insert(case.label, serde_json::to_value(detected)?);
    }
    Ok(Value::Object(results))
}

async fn auth_config_fixture() -> AuthResult<Json<Value>> {
    #[derive(Deserialize)]
    struct Case {
        options: Value,
        context: Option<Value>,
    }
    let cases: std::collections::BTreeMap<String, Case> = serde_json::from_slice(include_bytes!(
        "../../../fixtures/telemetry-auth-configuration.json"
    ))?;
    let configs: serde_json::Map<String, Value> = cases.into_iter().map(|(name, case)| {
        (name, get_telemetry_auth_config(&case.options, case.context.as_ref()))
    }).collect();
    Ok(Json(json!({ "node": configs, "default": configs })))
}

async fn runtime_fixture() -> AuthResult<Json<Value>> {
    #[derive(Deserialize)]
    struct Case {
        label: String,
        #[serde(flatten)]
        host: serde_json::Map<String, Value>,
    }
    let cases: Vec<Case> =
        serde_json::from_slice(include_bytes!("../../../fixtures/telemetry-runtime.json"))?;
    let results = cases
        .into_iter()
        .map(|case| {
            let runtime = RuntimeTelemetry::from_javascript(JavaScriptRuntime {
                user_agent: case.host.get("userAgent").and_then(Value::as_str),
                deno: case.host.get("deno").map(Value::as_str),
                bun: case.host.get("bun").map(Value::as_str),
                node_version: case.host.get("nodeVersion").and_then(Value::as_str),
            });
            (case.label, json!({ "node": runtime, "default": runtime }))
        })
        .collect();
    Ok(Json(Value::Object(results)))
}

#[derive(Default)]
struct CapturedSystem(Mutex<Option<Value>>);

#[async_trait::async_trait]
impl BetterAuthTelemetryTracker for CapturedSystem {
    async fn track(&self, event: BetterAuthTelemetryEvent) -> AuthResult<()> {
        if event.event.event_type == "init" {
            let mut observed = self
                .0
                .lock()
                .map_err(|_| AuthError::internal("System telemetry fixture lock poisoned"))?;
            *observed = event.event.payload.get("systemInfo").cloned();
        }
        Ok(())
    }
}

async fn system_fixture() -> AuthResult<Json<Value>> {
    #[derive(Deserialize)]
    struct Case {
        label: String,
        #[serde(default)]
        portable: bool,
        #[serde(default)]
        env: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        workerd: bool,
    }
    let source = include_bytes!("../../../fixtures/telemetry-system.json");
    let cases: Vec<Case> = serde_json::from_slice(source)?;
    let mut results = serde_json::Map::new();
    for case in cases {
        let system = if case.portable {
            let system =
                SystemTelemetry::portable_with(case.workerd, |name| case.env.get(name).cloned());
            serde_json::to_value(system)?
        } else {
            let tracker = Arc::new(CapturedSystem::default());
            _ = BetterAuthTelemetry::create_detected(
                BetterAuthTelemetryOptions {
                    enabled: true,
                    skip_test_check: true,
                    ..BetterAuthTelemetryOptions::default()
                },
                Some(tracker.clone()),
                json!({}),
                JavaScriptRuntime::default(),
            )
            .await;
            let mut observed = tracker
                .0
                .lock()
                .map_err(|_| AuthError::internal("System telemetry fixture lock poisoned"))?
                .take()
                .and_then(|system| system.as_object().cloned())
                .ok_or_else(|| AuthError::internal("Missing system telemetry initialization"))?;
            _ = observed.remove("deploymentVendor");
            let has_speed = observed
                .remove("cpuSpeed")
                .is_some_and(|speed| speed.is_u64());
            _ = observed.insert("hasCpuSpeed".into(), has_speed.into());
            Value::Object(observed)
        };
        _ = results.insert(case.label, system);
    }
    Ok(Json(Value::Object(results)))
}
