use alibi_core::utils::json::JsValue;
use serde_json::{Map, Value};

struct Projection {
    values: &'static [&'static str],
    flags: &'static [&'static str],
    nested: &'static [(&'static str, Projection)],
}

const fn fields(values: &'static [&'static str], flags: &'static [&'static str]) -> Projection {
    Projection {
        values,
        flags,
        nested: &[],
    }
}

impl Projection {
    fn read(&self, source: Option<&Value>) -> Map<String, Value> {
        let get = |key| source.and_then(|source| source.get(key));
        let mut output = Map::new();
        for &key in self.values {
            if let Some(value) = get(key) {
                _ = output.insert(key.into(), value.clone());
            }
        }
        for &key in self.flags {
            _ = output.insert(key.into(), Value::Bool(get(key).is_some_and(truthy)));
        }
        for (key, projection) in self.nested {
            _ = output.insert((*key).into(), projection.read(get(key)).into());
        }
        output
    }
}

const HOOKS: Projection = fields(&[], &["after", "before"]);
const WRITE_HOOKS: Projection = Projection {
    nested: &[("create", HOOKS), ("update", HOOKS)],
    ..fields(&[], &[])
};
const AUTH: Projection = Projection {
    values: &[],
    flags: &["secondaryStorage"],
    nested: &[
        (
            "emailVerification",
            fields(
                &["expiresIn"],
                &[
                    "sendVerificationEmail",
                    "sendOnSignUp",
                    "sendOnSignIn",
                    "autoSignInAfterVerification",
                    "beforeEmailVerification",
                    "afterEmailVerification",
                ],
            ),
        ),
        (
            "emailAndPassword",
            Projection {
                nested: &[("password", fields(&[], &["hash", "verify"]))],
                ..fields(
                    &[
                        "maxPasswordLength",
                        "minPasswordLength",
                        "resetPasswordTokenExpiresIn",
                    ],
                    &[
                        "enabled",
                        "disableSignUp",
                        "requireEmailVerification",
                        "sendResetPassword",
                        "onPasswordReset",
                        "autoSignIn",
                        "revokeSessionsOnPasswordReset",
                    ],
                )
            },
        ),
        (
            "user",
            Projection {
                nested: &[(
                    "changeEmail",
                    fields(&["enabled"], &["sendChangeEmailConfirmation"]),
                )],
                ..fields(&["modelName", "fields", "additionalFields"], &[])
            },
        ),
        (
            "verification",
            fields(&["modelName", "disableCleanup", "fields"], &[]),
        ),
        (
            "session",
            Projection {
                nested: &[(
                    "cookieCache",
                    fields(&["enabled", "maxAge", "strategy"], &[]),
                )],
                ..fields(
                    &[
                        "modelName",
                        "additionalFields",
                        "disableSessionRefresh",
                        "expiresIn",
                        "fields",
                        "freshAge",
                        "preserveSessionInDatabase",
                        "storeSessionInDatabase",
                        "updateAge",
                    ],
                    &[],
                )
            },
        ),
        (
            "account",
            Projection {
                nested: &[(
                    "accountLinking",
                    fields(
                        &[
                            "enabled",
                            "trustedProviders",
                            "updateUserInfoOnLink",
                            "allowUnlinkingAll",
                        ],
                        &[],
                    ),
                )],
                ..fields(
                    &[
                        "modelName",
                        "fields",
                        "encryptOAuthTokens",
                        "updateAccountOnSignIn",
                    ],
                    &[],
                )
            },
        ),
        ("hooks", HOOKS),
        (
            "advanced",
            Projection {
                nested: &[
                    (
                        "crossSubDomainCookies",
                        fields(&["enabled", "additionalCookies"], &["domain"]),
                    ),
                    (
                        "database",
                        fields(&["generateId", "defaultFindManyLimit"], &[]),
                    ),
                    (
                        "ipAddress",
                        fields(&["disableIpTracking", "ipAddressHeaders"], &[]),
                    ),
                ],
                ..fields(
                    &["useSecureCookies", "disableCSRFCheck"],
                    &["cookiePrefix", "cookies"],
                )
            },
        ),
        (
            "rateLimit",
            fields(
                &["storage", "modelName", "window", "enabled", "max"],
                &["customStorage"],
            ),
        ),
        ("onAPIError", fields(&["errorURL", "throw"], &["onError"])),
        ("logger", fields(&["disabled", "level"], &["log"])),
        (
            "databaseHooks",
            Projection {
                nested: &[
                    ("user", WRITE_HOOKS),
                    ("session", WRITE_HOOKS),
                    ("account", WRITE_HOOKS),
                    ("verification", WRITE_HOOKS),
                ],
                ..fields(&[], &[])
            },
        ),
    ],
};

const PROVIDER: Projection = fields(
    &["disableImplicitSignUp", "disableSignUp", "prompt", "scope"],
    &[
        "mapProfileToUser",
        "disableDefaultScope",
        "disableIdTokenSignIn",
        "getUserInfo",
        "overrideUserInfoOnSignIn",
        "verifyIdToken",
        "refreshAccessToken",
    ],
);

/// Build the Better Auth configuration fingerprint from serializable auth options.
/// Supply resolved provider options and represent an installed callback with a truthy value.
#[must_use]
pub fn get_telemetry_auth_config(options: &Value, context: Option<&Value>) -> Value {
    let mut config = AUTH.read(Some(options));
    config.extend(fields(&["database", "adapter"], &[]).read(context));
    let providers = options
        .get("socialProviders")
        .and_then(Value::as_object)
        .into_iter()
        .flatten();
    let mut providers: Vec<_> = providers.collect();
    providers
        .sort_by_cached_key(|(id, _)| alibi_core::utils::json::array_index(id).unwrap_or(u32::MAX));
    let providers: Vec<_> = providers
        .into_iter()
        .map(|(id, provider)| {
            let mut result = Map::new();
            if truthy(provider) {
                _ = result.insert("id".into(), Value::String(id.clone()));
                result.extend(PROVIDER.read(Some(provider)));
            }
            Value::Object(result)
        })
        .collect();
    _ = config.insert("socialProviders".into(), Value::Array(providers));
    if let Some(plugins) = options.get("plugins").and_then(Value::as_array) {
        let plugins = plugins
            .iter()
            .filter_map(|plugin| plugin.get("id"))
            .filter(|id| id.is_string())
            .cloned()
            .collect();
        _ = config.insert("plugins".into(), Value::Array(plugins));
    }
    let origins = options
        .get("trustedOrigins")
        .and_then(|origins| match origins {
            Value::Array(list) => Some(Value::from(list.len())),
            Value::String(value) => Some(Value::from(value.encode_utf16().count())),
            object => object.get("length").cloned(),
        });
    if let Some(origins) = origins {
        _ = config.insert("trustedOrigins".into(), origins);
    }
    if let Some(advanced) = config.get_mut("advanced").and_then(Value::as_object_mut) {
        let attributes = options.pointer("/advanced/defaultCookieAttributes");
        let schema = fields(
            &["expires", "secure", "sameSite", "path", "httpOnly"],
            &["domain"],
        );
        _ = advanced.insert("cookieAttributes".into(), schema.read(attributes).into());
    }
    Value::Object(config)
}

fn truthy(value: &Value) -> bool {
    JsValue::from(value.clone()).is_truthy()
}
