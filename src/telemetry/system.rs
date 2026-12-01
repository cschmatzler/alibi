mod fingerprint;
pub use fingerprint::SystemTelemetry;

const VENDORS: &[(&str, &[&str])] = &[
    ("cloudflare", &["CF_PAGES", "CF_PAGES_URL", "CF_ACCOUNT_ID"]),
    ("vercel", &["VERCEL", "VERCEL_URL", "VERCEL_ENV"]),
    ("netlify", &["NETLIFY", "NETLIFY_URL"]),
    (
        "render",
        &[
            "RENDER",
            "RENDER_URL",
            "RENDER_INTERNAL_HOSTNAME",
            "RENDER_SERVICE_ID",
        ],
    ),
    (
        "aws",
        &[
            "AWS_LAMBDA_FUNCTION_NAME",
            "AWS_EXECUTION_ENV",
            "LAMBDA_TASK_ROOT",
        ],
    ),
    (
        "gcp",
        &[
            "GOOGLE_CLOUD_FUNCTION_NAME",
            "GOOGLE_CLOUD_PROJECT",
            "GCP_PROJECT",
            "K_SERVICE",
        ],
    ),
    (
        "azure",
        &[
            "AZURE_FUNCTION_NAME",
            "FUNCTIONS_WORKER_RUNTIME",
            "WEBSITE_INSTANCE_ID",
            "WEBSITE_SITE_NAME",
        ],
    ),
    ("deno-deploy", &["DENO_DEPLOYMENT_ID", "DENO_REGION"]),
    ("fly-io", &["FLY_APP_NAME", "FLY_REGION", "FLY_ALLOC_ID"]),
    (
        "railway",
        &["RAILWAY_STATIC_URL", "RAILWAY_ENVIRONMENT_NAME"],
    ),
    ("heroku", &["DYNO", "HEROKU_APP_NAME"]),
    (
        "digitalocean",
        &["DO_DEPLOYMENT_ID", "DO_APP_NAME", "DIGITALOCEAN"],
    ),
    ("koyeb", &["KOYEB", "KOYEB_DEPLOYMENT_ID", "KOYEB_APP_NAME"]),
];

/// Identify the first matching deployment vendor from the current environment.
#[must_use]
pub fn deployment_vendor() -> Option<&'static str> {
    deployment_vendor_with(false, |name| std::env::var(name).ok())
}

/// Identify a deployment vendor with an explicit Workers runtime hint and environment lookup.
pub fn deployment_vendor_with(
    workerd: bool,
    get: impl Fn(&str) -> Option<String>,
) -> Option<&'static str> {
    if workerd {
        return Some("cloudflare");
    }
    VENDORS.iter().find_map(|&(vendor, indicators)| {
        indicators
            .iter()
            .any(|name| get(name).is_some_and(|value| !value.is_empty()))
            .then_some(vendor)
    })
}

/// Container indicators included in Better Auth system telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ContainerTelemetry {
    #[serde(rename = "isWSL")]
    pub is_wsl: bool,
    #[serde(rename = "isDocker")]
    pub is_docker: bool,
}

impl ContainerTelemetry {
    /// Detect Docker and WSL on the current host.
    pub async fn discover() -> Self {
        static DOCKER: tokio::sync::OnceCell<bool> = tokio::sync::OnceCell::const_new();
        static CONTAINER: tokio::sync::OnceCell<bool> = tokio::sync::OnceCell::const_new();
        let root = std::path::Path::new("/");
        let is_docker = *DOCKER.get_or_init(|| detect_docker(root)).await;
        let release = tokio::fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
            .await
            .unwrap_or_default();
        let mut is_wsl = detect_wsl(root, std::env::consts::OS, &release).await;
        if is_wsl {
            is_wsl = !*CONTAINER
                .get_or_init(|| inside_container(root, is_docker))
                .await;
        }
        Self { is_wsl, is_docker }
    }

    /// Probe an explicit filesystem root with an application-supplied platform and release.
    pub async fn discover_at(root: &std::path::Path, platform: &str, release: &str) -> Self {
        let is_docker = detect_docker(root).await;
        let is_wsl =
            detect_wsl(root, platform, release).await && !inside_container(root, is_docker).await;
        Self { is_wsl, is_docker }
    }
}

async fn detect_docker(root: &std::path::Path) -> bool {
    tokio::fs::metadata(root.join(".dockerenv")).await.is_ok()
        || tokio::fs::read(root.join("proc/self/cgroup"))
            .await
            .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains("docker"))
}

async fn inside_container(root: &std::path::Path, is_docker: bool) -> bool {
    is_docker
        || tokio::fs::metadata(root.join("run/.containerenv"))
            .await
            .is_ok()
}

async fn detect_wsl(root: &std::path::Path, platform: &str, release: &str) -> bool {
    platform == "linux"
        && (release.to_ascii_lowercase().contains("microsoft")
            || tokio::fs::read(root.join("proc/version"))
                .await
                .is_ok_and(|bytes| {
                    String::from_utf8_lossy(&bytes)
                        .to_ascii_lowercase()
                        .contains("microsoft")
                }))
}
