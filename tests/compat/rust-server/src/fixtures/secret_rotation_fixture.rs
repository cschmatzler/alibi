use alibi::plugins::oauth::encryption::{
    decrypt_token_with_config, encrypt_token_with_config, format_envelope, parse_envelope,
};
use alibi::utils::{json::JsValue, jwe};
use alibi::{AuthConfig, AuthError, AuthResult, ManagedSecrets};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Entry {
    version: Value,
    value: String,
}

fn managed(entries: Vec<Entry>) -> AuthResult<ManagedSecrets> {
    let entries = entries
        .into_iter()
        .map(|Entry { version, value }| {
            ManagedSecrets::parse_entry_version(&JsValue::from(version))
                .map(|version| (version, value))
        })
        .collect::<AuthResult<Vec<_>>>()?;
    ManagedSecrets::from_ordered_entries(entries)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CipherKey {
    Legacy(String),
    Managed {
        keys: Vec<(u64, String)>,
        #[serde(rename = "currentVersion")]
        current_version: u64,
        #[serde(rename = "legacySecret")]
        legacy_secret: Option<String>,
    },
}

impl CipherKey {
    fn into_config(self) -> AuthResult<AuthConfig> {
        match self {
            Self::Legacy(secret) => Ok(AuthConfig::new(secret)),
            Self::Managed {
                mut keys,
                current_version,
                legacy_secret,
            } => {
                let index = keys
                    .iter()
                    .position(|(version, _)| *version == current_version)
                    .ok_or_else(|| {
                        AuthError::Encryption(format!(
                            "Secret version {current_version} not found in keys"
                        ))
                    })?;
                keys[..=index].rotate_right(1);
                let managed = ManagedSecrets::from_ordered_entries(keys)?
                    .with_legacy_secret(legacy_secret.unwrap_or_default());
                Ok(AuthConfig::default().managed_secrets(managed))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Probe {
    ParseEnv {
        value: Option<String>,
    },
    Validate {
        entries: Vec<Entry>,
    },
    Build {
        entries: Vec<Entry>,
        legacy: String,
    },
    ParseEnvelope {
        value: String,
    },
    FormatEnvelope {
        version: u64,
        ciphertext: String,
    },
    Encrypt {
        key: CipherKey,
        data: String,
    },
    Decrypt {
        key: CipherKey,
        data: String,
    },
    EncryptJwe {
        key: CipherKey,
        payload: Value,
        salt: String,
        expires_in: f64,
    },
    DecryptJwe {
        key: CipherKey,
        data: String,
        salt: String,
    },
}

fn observe(probe: Probe) -> AuthResult<Value> {
    Ok(match probe {
        Probe::ParseEnv { value } => json!(
            ManagedSecrets::parse_env_entries(value.as_deref())?.map(|entries| {
                entries
                    .into_iter()
                    .map(|(version, value)| json!({"version":version,"value":value}))
                    .collect::<Vec<_>>()
            })
        ),
        Probe::Validate { entries } => {
            managed(entries)?.validate()?;
            Value::Null
        }
        Probe::Build { entries, legacy } => {
            let versions = entries
                .iter()
                .map(|entry| ManagedSecrets::parse_entry_version(&JsValue::from(&entry.version)))
                .collect::<AuthResult<Vec<_>>>()?;
            let keys = managed(entries)?.with_legacy_secret(legacy);
            let ordered = versions
                .into_iter()
                .map(|version| (version, keys.key(version)))
                .collect::<Vec<_>>();
            json!({"keys":ordered,"currentVersion":keys.current_version(),"legacySecret":keys.legacy_secret()})
        }
        Probe::ParseEnvelope { value } => json!(
            parse_envelope(&value)
                .map(|(version, ciphertext)| json!({"version":version,"ciphertext": ciphertext}))
        ),
        Probe::FormatEnvelope {
            version,
            ciphertext,
        } => json!(format_envelope(version, &ciphertext)),
        Probe::Encrypt { key, data } => {
            json!(encrypt_token_with_config(&data, &key.into_config()?)?)
        }
        Probe::Decrypt { key, data } => {
            json!(decrypt_token_with_config(&data, &key.into_config()?)?)
        }
        Probe::EncryptJwe {
            key,
            payload,
            salt,
            expires_in,
        } => json!(jwe::encode(
            key.into_config()?.current_secret(),
            &salt,
            &payload,
            expires_in
        )?),
        Probe::DecryptJwe { key, data, salt } => key
            .into_config()?
            .encryption_readers()
            .find_map(|key| jwe::decode_parsed(key, &salt, &data).ok())
            .unwrap_or_default(),
    })
}

async fn run(Json(probes): Json<Vec<Probe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| match observe(probe) {
                Ok(result) => result,
                Err(AuthError::Config(message) | AuthError::Encryption(message)) => {
                    json!({"error":message})
                }
                Err(error) => json!({"error":error.to_string()}),
            })
            .collect(),
    )
}

pub(crate) fn router() -> Router {
    Router::new().route("/api/auth/__test/secret-rotation", post(run))
}
