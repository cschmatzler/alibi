use super::{JavaScriptRuntime, ProjectTelemetry, RuntimeTelemetry, SystemTelemetry};
use serde::Serialize;
use serde_json::Value;

/// The fields sent with an opt-in telemetry initialization event.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryFingerprint {
    pub config: Value,
    pub runtime: RuntimeTelemetry,
    #[serde(flatten)]
    pub project: ProjectTelemetry,
    pub system_info: SystemTelemetry,
}

impl TelemetryFingerprint {
    /// Detect host and project information and include the supplied auth configuration fingerprint.
    pub async fn discover(config: Value, javascript: JavaScriptRuntime<'_>) -> Self {
        let runtime = RuntimeTelemetry::from_javascript(javascript);
        let (project, system_info) = tokio::join!(
            ProjectTelemetry::discover(),
            SystemTelemetry::discover(runtime.name == "workerd"),
        );
        Self {
            config,
            runtime,
            project,
            system_info,
        }
    }
}
