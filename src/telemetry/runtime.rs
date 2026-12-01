/// JavaScript host observations used by telemetry when Alibi runs behind a bridge.
#[derive(Clone, Copy, Debug, Default)]
pub struct JavaScriptRuntime<'a> {
    pub user_agent: Option<&'a str>,
    /// A declared Deno global can be present without a version.
    pub deno: Option<Option<&'a str>>,
    /// A declared Bun global can be present without a version.
    pub bun: Option<Option<&'a str>>,
    pub node_version: Option<&'a str>,
}

/// Runtime information included in the telemetry initialization payload.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RuntimeTelemetry {
    pub name: &'static str,
    pub version: Option<String>,
}

impl RuntimeTelemetry {
    /// Resolve WinterTC runtime names using Better Auth's detection order.
    #[must_use]
    pub fn from_javascript(host: JavaScriptRuntime<'_>) -> Self {
        let (name, version) = if host.user_agent == Some("Cloudflare-Workers") {
            ("workerd", None)
        } else if let Some(version) = host.deno {
            ("deno", version)
        } else if let Some(version) = host.bun {
            ("bun", version)
        } else if let Some(version) = host.node_version.filter(|value| !value.is_empty()) {
            ("node", Some(version))
        } else {
            ("edge", None)
        };
        Self {
            name,
            version: version.map(str::to_owned),
        }
    }
}
