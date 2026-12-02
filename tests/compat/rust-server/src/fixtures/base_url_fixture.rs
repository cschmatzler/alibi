use alibi::config::{
    BaseUrlProtocol, DynamicBaseUrl, matches_base_host_pattern, request_base_host,
    request_base_protocol, resolve_static_base_url,
};
use alibi::{AuthConfig, AuthError, AuthRequest, AuthResult, HttpMethod};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Http,
    Https,
    Auto,
}

impl From<Protocol> for BaseUrlProtocol {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Http => Self::Http,
            Protocol::Https => Self::Https,
            Protocol::Auto => Self::Auto,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DynamicBase {
    allowed_hosts: Vec<String>,
    protocol: Option<Protocol>,
    fallback: Option<String>,
}

impl From<DynamicBase> for DynamicBaseUrl {
    fn from(value: DynamicBase) -> Self {
        Self {
            allowed_hosts: value.allowed_hosts,
            protocol: value.protocol.map(Into::into),
            fallback: value.fallback,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Base {
    Static(String),
    Dynamic(DynamicBase),
}

#[derive(Deserialize)]
struct RequestSource {
    url: url::Url,
    headers: Vec<(String, String)>,
}

impl From<RequestSource> for AuthRequest {
    fn from(value: RequestSource) -> Self {
        let mut request = Self::new(HttpMethod::Get, value.url.path()).with_url(value.url);
        request.headers.extend(value.headers);
        request
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Probe {
    Trim {
        value: String,
    },
    Matches {
        host: String,
        pattern: String,
    },
    Trusted {
        url: String,
        patterns: Vec<String>,
        allow_relative_paths: bool,
    },
    Host {
        source: RequestSource,
        trust_proxy: bool,
    },
    Protocol {
        source: RequestSource,
        protocol: Option<Protocol>,
        trust_proxy: bool,
    },
    Dynamic {
        config: DynamicBase,
        source: RequestSource,
        path: String,
        trust_proxy: bool,
    },
    #[serde(alias = "static")]
    Resolve {
        config: Option<Base>,
        source: Option<RequestSource>,
        path: Option<String>,
        load_env: Option<bool>,
        trust_proxy: bool,
    },
}

fn resolve(probe: Probe) -> AuthResult<Value> {
    Ok(match probe {
        Probe::Trim { value } => json!(value.trim_end_matches('/')),
        Probe::Matches { host, pattern } => json!(matches_base_host_pattern(&host, &pattern)),
        Probe::Trusted {
            url,
            patterns,
            allow_relative_paths,
        } => {
            let config = AuthConfig::new("trusted-origin-fixture")
                .base_url("http://localhost:3000")
                .trusted_origins(patterns);
            let trusted = if allow_relative_paths {
                config.is_redirect_target_trusted(&url)
            } else {
                config.is_origin_trusted(&url)
            };
            json!(trusted)
        }
        Probe::Host {
            source,
            trust_proxy,
        } => json!(request_base_host(&source.into(), trust_proxy)),
        Probe::Protocol {
            source,
            protocol,
            trust_proxy,
        } => {
            json!(request_base_protocol(
                &source.into(),
                protocol.map(Into::into),
                trust_proxy
            ))
        }
        Probe::Dynamic {
            config,
            source,
            path,
            trust_proxy,
        } => {
            json!(DynamicBaseUrl::from(config).resolve_base_url(
                &source.into(),
                &path,
                trust_proxy
            )?)
        }
        Probe::Resolve {
            config,
            source,
            path,
            load_env,
            trust_proxy,
        } => {
            let request = source.map(Into::into);
            let path = path.as_deref().unwrap_or("/api/auth");
            let load_env = load_env.unwrap_or(true);
            let value = match config {
                Some(Base::Dynamic(config)) => match request.as_ref() {
                    Some(request) => Some(DynamicBaseUrl::from(config).resolve_base_url(
                        request,
                        path,
                        trust_proxy,
                    )?),
                    None => resolve_static_base_url(
                        config.fallback.as_deref(),
                        path,
                        None,
                        load_env,
                        trust_proxy,
                    )?,
                },
                Some(Base::Static(config)) => resolve_static_base_url(
                    Some(&config),
                    path,
                    request.as_ref(),
                    load_env,
                    trust_proxy,
                )?,
                None => {
                    resolve_static_base_url(None, path, request.as_ref(), load_env, trust_proxy)?
                }
            };
            json!(value)
        }
    })
}

async fn observe(Json(probes): Json<Vec<Probe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| match resolve(probe) {
                Ok(value) => value,
                Err(AuthError::Config(message)) => json!({"error": message}),
                Err(error) => json!({"error": error.to_string()}),
            })
            .collect(),
    )
}

pub(crate) fn router() -> Router {
    Router::new().route("/api/auth/__test/base-url-utilities", post(observe))
}
