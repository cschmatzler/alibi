use super::{ContainerTelemetry, deployment_vendor_with};
use serde::Serialize;
use std::io::IsTerminal;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

/// Host details included in the telemetry initialization payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemTelemetry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_vendor: Option<Option<&'static str>>,
    pub system_platform: Option<String>,
    pub system_release: Option<String>,
    pub system_architecture: Option<String>,
    pub cpu_count: Option<usize>,
    pub cpu_model: Option<String>,
    pub cpu_speed: Option<u64>,
    pub memory: Option<u64>,
    #[serde(rename = "isWSL")]
    pub is_wsl: Option<bool>,
    #[serde(rename = "isDocker")]
    pub is_docker: Option<bool>,
    #[serde(rename = "isTTY", skip_serializing_if = "Option::is_none")]
    pub is_tty: Option<Option<bool>>,
}

impl SystemTelemetry {
    /// Detect system information and deployment markers on the current host.
    pub async fn discover(workerd: bool) -> Self {
        let Ok(Some(mut system)) = tokio::task::spawn_blocking(detect_host).await else {
            return Self {
                is_tty: Some(None),
                ..Self::default()
            };
        };
        let container = ContainerTelemetry::discover().await;
        system.is_wsl = Some(container.is_wsl);
        system.is_docker = Some(container.is_docker);
        system.deployment_vendor = Some(deployment_vendor_with(workerd, |name| {
            std::env::var(name).ok()
        }));
        system
    }

    /// Report deployment information when the runtime cannot read host system data.
    pub fn portable_with(workerd: bool, get: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            deployment_vendor: Some(deployment_vendor_with(workerd, get)),
            is_tty: Some(None),
            ..Self::default()
        }
    }
}

fn detect_host() -> Option<SystemTelemetry> {
    let release = node_release()?;
    let system = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_frequency())
            .with_memory(MemoryRefreshKind::nothing().with_ram()),
    )
    .ok()?;
    let cpu = system.cpus().first();
    Some(SystemTelemetry {
        system_platform: Some(node_platform().into()),
        system_release: Some(release),
        system_architecture: Some(node_architecture().into()),
        cpu_count: Some(system.cpus().len()),
        cpu_model: cpu.map(|cpu| cpu.brand().to_owned()),
        cpu_speed: cpu.map(sysinfo::Cpu::frequency),
        memory: Some(system.total_memory()),
        is_tty: std::io::stdout().is_terminal().then_some(Some(true)),
        ..SystemTelemetry::default()
    })
}

fn node_release() -> Option<String> {
    let release = System::kernel_version().ok()?;
    if cfg!(target_os = "windows") {
        let system = System::os_version().ok()?;
        let (major, _) = system.split_once(' ')?;
        // Both Windows 10 and Windows 11 report NT major version 10.
        let major = if major == "11" { "10" } else { major };
        Some(format!("{major}.0.{release}"))
    } else {
        Some(release)
    }
}

fn node_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        platform => platform,
    }
}

fn node_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86" => "ia32",
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "powerpc" => "ppc",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        architecture => architecture,
    }
}
