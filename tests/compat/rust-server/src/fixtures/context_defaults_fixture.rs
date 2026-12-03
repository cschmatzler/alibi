//! Observe the initialized auth options through the ordinary builder.
use alibi::{
    AuthBuilder, AuthConfig, AuthResult, CookieCacheConfig, CookieCacheStrategy,
    CookieRefreshCache, MemoryCacheAdapter, OAuthStateStrategy,
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Options {
    #[serde(rename = "baseURL")]
    base_url: Option<String>,
    base_path: Option<String>,
    app_name: Option<String>,
    trusted_origins: Vec<String>,
    database: bool,
    secondary_storage: bool,
    session: Session,
    account: Account,
    advanced: Advanced,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Session {
    update_age: Option<i64>,
    expires_in: Option<i64>,
    fresh_age: Option<i64>,
    cookie_cache: Option<Cache>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Cache {
    max_age: Option<f64>,
    refresh_cache: Option<Refresh>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Refresh {
    Enabled(bool),
    Age {
        #[serde(rename = "updateAge")]
        update_age: f64,
    },
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Account {
    store_state_strategy: Option<Strategy>,
    skip_state_cookie_check: bool,
    store_account_cookie: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Strategy {
    Cookie,
    Database,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Advanced {
    disable_origin_check: Option<bool>,
    #[serde(rename = "disableCSRFCheck")]
    disable_csrf_check: Option<bool>,
}

async fn observe(secret: &'static str, options: Options) -> AuthResult<Value> {
    use chrono::Duration;

    let mut config = AuthConfig::new(secret);
    if let Some(base_url) = options.base_url {
        config = config.base_url(base_url);
    }
    if let Some(path) = options.base_path {
        config = config.base_path(path);
    }
    if let Some(name) = options.app_name {
        config = config.app_name(name);
    }
    config.trusted_origins = options
        .trusted_origins
        .into_iter()
        .filter(|origin| !origin.is_empty())
        .collect();
    if let Some(disabled) = options.advanced.disable_origin_check {
        config = config.disable_origin_check(disabled);
    }
    if let Some(disabled) = options.advanced.disable_csrf_check {
        config = config.disable_csrf_check(disabled);
    }
    if let Some(age) = options.session.update_age {
        config.session.update_age = Some(Duration::seconds(age));
    }
    if let Some(age) = options.session.fresh_age {
        config.session.fresh_age = Some(Duration::seconds(age));
    }
    if let Some(expires) = options.session.expires_in {
        config.session.expires_in = Duration::seconds(expires);
    }
    if options.secondary_storage {
        config.session.secondary_storage = Some(Arc::new(MemoryCacheAdapter::new()));
    }
    let stateful = options.database || options.secondary_storage;
    if let Some(cache) = options.session.cookie_cache {
        if let Some(max_age) = cache.max_age {
            config.session.cookie_cache = Some(CookieCacheConfig {
                enabled: !stateful,
                strategy: if stateful {
                    CookieCacheStrategy::Compact
                } else {
                    CookieCacheStrategy::Jwe
                },
                max_age,
                ..Default::default()
            });
        }
        if let Some(refresh) = cache.refresh_cache {
            config.session.cookie_refresh_cache = match refresh {
                Refresh::Enabled(true) => CookieRefreshCache::Automatic,
                Refresh::Enabled(false) => {
                    if !stateful {
                        config.session = config.session.stateless();
                    }
                    CookieRefreshCache::Disabled
                }
                Refresh::Age { update_age } => CookieRefreshCache::UpdateAge(update_age),
            };
        }
    }
    if let Some(strategy) = options.account.store_state_strategy {
        config.account.store_state_strategy = match strategy {
            Strategy::Cookie => OAuthStateStrategy::Cookie,
            Strategy::Database => OAuthStateStrategy::Database,
        };
    }
    config.account.skip_state_cookie_check = options.account.skip_state_cookie_check;
    let mut builder = if options.database {
        AuthBuilder::in_memory(config)
    } else {
        AuthBuilder::without_database(config)
    };
    if let Some(store) = options.account.store_account_cookie {
        builder = builder.store_account_cookie(store);
    }
    let auth = builder.build().await?;
    let config = auth.config();
    let trusted_origins: Vec<_> = url::Url::parse(&config.base_url)
        .ok()
        .map(|url| url.origin().ascii_serialization())
        .into_iter()
        .chain(config.trusted_origins.iter().cloned())
        .collect();
    let session = &config.session;
    let renewal = session.cookie_refresh_cache.renewal_age(
        session
            .cookie_cache
            .as_ref()
            .map_or(300.0, |cache| cache.max_age),
    );
    Ok(json!({
        "appName": config.app_name,
        "baseURL": format!("{}{}", config.base_url.trim_end_matches('/'), config.base_path.trim_end_matches('/')),
        "trustedOrigins": trusted_origins,
        "sessionConfig": {
            "expiresIn": session.expires_in.num_seconds(),
            "updateAge": session.update_age.map_or(0, |age| age.num_seconds()),
            "freshAge": session.fresh_age.map_or(0, |age| age.num_seconds()),
            "cookieRefreshCache": renewal.map_or(Value::Bool(false), |age| json!({"enabled":true,"updateAge":age})),
        },
        "skipOriginCheck": config.advanced.disable_origin_check,
        "skipCSRFCheck": config.advanced.disable_csrf_check.unwrap_or(false),
        "oauthConfig": {
            "storeStateStrategy": match config.account.store_state_strategy {
               OAuthStateStrategy::Automatic => "automatic",
               OAuthStateStrategy::Cookie => "cookie",
               OAuthStateStrategy::Database => "database",
            },
            "skipStateCookieCheck": config.account.skip_state_cookie_check,
        },
        "options": { "account": { "storeAccountCookie": config.account.store_account_cookie } },
    }))
}

pub(crate) fn router(secret: &'static str) -> Router {
    Router::new().route(
        "/api/auth/__test/context-defaults",
        post(move |Json(probes): Json<Vec<Options>>| async move {
            let mut results = Vec::with_capacity(probes.len());
            for probe in probes {
                results.push(observe(secret, probe).await?);
            }
            Ok::<_, alibi::AuthError>(Json(results))
        }),
    )
}
