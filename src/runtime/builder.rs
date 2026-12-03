use super::{
    Alibi, ApiErrorHandler, Arc, AuthBuilder, AuthConfig, AuthContext, AuthError, AuthInitContext,
    AuthPlugin, AuthResult, AuthSchema, AuthStore, BodyLimitMiddleware, CorsConfig, CorsMiddleware,
    CsrfMiddleware, EmailProvider, Middleware, OpenApiRegistry, RateLimitConfig,
    RateLimitMiddleware, SessionManager,
};
impl<S: AuthSchema> AuthBuilder<S> {
    /// Create an instance builder with the core API installed at build time.
    /// Email/password and username authentication remain disabled until an
    /// explicit email/password plugin enables them. Explicit core plugins keep
    /// their configuration; custom plugins keep their dispatch priority.
    #[must_use]
    pub fn new(config: AuthConfig) -> Self {
        Self {
            config,
            telemetry: crate::telemetry::TelemetryConfig::default(),
            store: None,
            has_external_store: false,
            plugins: Vec::new(),
            csrf_config: None,
            rate_limit_config: None,
            cors_config: None,
            body_limit_config: None,
            custom_middlewares: Vec::new(),
            endpoint_hooks: Vec::new(),
            api_error_handler: None,
        }
    }

    /// Set the shared auth store implementation.
    #[must_use]
    pub fn store<T>(mut self, store: T) -> Self
    where
        T: AuthStore<S> + 'static,
    {
        self.store = Some(Arc::new(store));
        self.has_external_store = true;
        self
    }

    /// Set the shared auth store implementation using an existing [`Arc`].
    #[must_use]
    pub fn store_arc(mut self, store: Arc<dyn AuthStore<S>>) -> Self {
        self.store = Some(store);
        self.has_external_store = true;
        self
    }

    /// Override account-cookie storage after the builder selects its defaults.
    #[must_use]
    pub const fn store_account_cookie(mut self, enabled: bool) -> Self {
        self.config.account.store_account_cookie = enabled;
        self
    }

    /// Add a plugin to the authentication system.
    #[must_use]
    pub fn plugin<P: AuthPlugin<S> + 'static>(mut self, plugin: P) -> Self {
        self.plugins.push(Box::new(plugin));
        self
    }

    /// Register configured application hooks before installed plugin endpoint hooks.
    #[must_use]
    pub fn endpoint_hook<H: alibi_core::endpoint::EndpointHook<S> + 'static>(
        mut self,
        hook: H,
    ) -> Self {
        self.endpoint_hooks.push(Arc::new(hook));
        self
    }

    /// Observe failures caught by the HTTP router before the response is sent.
    #[must_use]
    pub fn on_api_error<H: ApiErrorHandler<S> + 'static>(mut self, handler: H) -> Self {
        self.api_error_handler = Some(Arc::new(handler));
        self
    }

    /// Configure rate limiting.
    #[must_use]
    pub fn rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit_config = Some(config);
        self
    }

    /// Configure CORS.
    #[must_use]
    pub fn cors(mut self, config: CorsConfig) -> Self {
        self.cors_config = Some(config);
        self
    }

    /// Set the email provider.
    #[must_use]
    pub fn email_provider<E: EmailProvider + 'static>(mut self, provider: E) -> Self {
        self.config.email_provider = Some(Arc::new(provider));
        self
    }

    /// Add a custom middleware.
    #[must_use]
    pub fn middleware<M: Middleware + 'static>(mut self, mw: M) -> Self {
        self.custom_middlewares.push(Box::new(mw));
        self
    }

    /// Build the `Alibi` instance.
    ///
    /// Appends nonempty, comma-separated entries from
    /// `BETTER_AUTH_TRUSTED_ORIGINS` to the configured origins.
    /// Reads `BETTER_AUTH_SECRET` and `AUTH_SECRET` when no signing key is
    /// supplied, and `BETTER_AUTH_SECRETS` when no managed ring is supplied.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration validation or plugin initialization fails.
    pub async fn build(mut self) -> AuthResult<Alibi<S>> {
        if self.config.app_name.is_empty() {
            self.config.app_name.push_str(AuthConfig::DEFAULT_APP_NAME);
        }
        self.config.session.expires_in = self.config.session.effective_expires_in();
        resolve_static_mount(&mut self.config)?;
        self.config.resolve_origin_check_defaults();
        self.resolve_oauth_state_strategy();
        resolve_environment_secrets(&mut self.config)?;
        self.config.validate()?;
        normalize_session_cookie_name(&mut self.config);
        log_endpoint_conflicts(&self.plugins);
        let invalid_proxies: Vec<_> = self
            .config
            .advanced
            .ip_address
            .invalid_trusted_proxies()
            .collect();
        if !invalid_proxies.is_empty() {
            tracing::warn!(
                "Ignoring invalid `advanced.ipAddress.trustedProxies` entries: {}. Each entry must be an IP address or CIDR range.",
                invalid_proxies.join(", ")
            );
        }
        if (self.has_external_store || self.config.session.secondary_storage.is_some())
            && !matches!(
                self.config.session.cookie_refresh_cache,
                alibi_core::CookieRefreshCache::Disabled
            )
        {
            tracing::warn!(
                "[better-auth] `session.cookieCache.refreshCache` is enabled while `database` or `secondaryStorage` is configured. `refreshCache` is meant for stateless (DB-less) setups. Disabling `refreshCache` — remove it from your config to silence this warning."
            );
            self.config.session.cookie_refresh_cache = alibi_core::CookieRefreshCache::Disabled;
        }
        self.install_core_plugins();
        let mut verification_fields = crate::field_policy::FieldConfigs::new();
        for plugin in &self.plugins {
            verification_fields.extend(plugin.verification_fields());
            self.config
                .trusted_origins
                .extend(plugin.trusted_origins().into_iter().map(str::to_owned));
            for path in plugin.origin_check_skip_paths() {
                if !self
                    .config
                    .advanced
                    .disable_origin_check_paths
                    .iter()
                    .any(|existing| existing == path)
                {
                    self.config
                        .advanced
                        .disable_origin_check_paths
                        .push(path.into());
                }
            }
        }
        if !verification_fields.is_empty() {
            verification_fields.extend(std::mem::take(
                &mut self.config.verification.additional_fields,
            ));
            self.config.verification.additional_fields = verification_fields;
        }

        self.config.session.secondary_storage = self
            .config
            .session
            .secondary_storage
            .take()
            .map(alibi_core::store::redact_cache_errors);
        self.config.verification.secondary_storage = self
            .config
            .verification
            .secondary_storage
            .take()
            .map(alibi_core::store::redact_cache_errors);
        self.config
            .trusted_origins
            .retain(|origin| !origin.is_empty());
        let startup_origins = if let Some(resolver) = &self.config.trusted_origins_resolver {
            let mut origins = resolver.resolve_initial().await?;
            origins.retain(|origin| !origin.is_empty());
            origins
        } else {
            Vec::new()
        };
        self.resolve_trusted_providers().await?;
        let dynamic_origins = self.config.dynamic_base_url.as_ref().map_or_else(
            Vec::new,
            alibi_core::config::DynamicBaseUrl::trusted_origins,
        );
        let mut dynamic_count = dynamic_origins.len();
        let origin_start = self.config.trusted_origins.len();
        super::append_environment_origins(&mut self.config);
        let environment_origins = origin_start..self.config.trusted_origins.len();
        let mut request_config = Arc::new(self.config);
        let mut config = Arc::clone(&request_config);
        if !startup_origins.is_empty() || config.dynamic_base_url.is_some() {
            // HTTP and dynamic direct dispatch resolve from the unmodified request config.
            let config = Arc::make_mut(&mut config);
            config
                .trusted_origins
                .splice(origin_start..origin_start, startup_origins);
            config.trusted_origins.splice(..0, dynamic_origins);
            if config.dynamic_base_url.is_some() {
                config.base_url.clear();
            }
        }
        let store = self
            .store
            .ok_or_else(|| AuthError::config("Auth store not configured"))?;

        if config.verification.uses_database() && !config.verification.additional_fields.is_empty()
        {
            store.install_verification_field_indexes(&config.verification.additional_fields);
        }
        let mut init_context = AuthInitContext::new(Arc::clone(&config), Arc::clone(&store));
        init_context.initialize_plugins(&self.plugins).await?;
        if !Arc::ptr_eq(&config, &init_context.config) {
            let mut request = (*init_context.config).clone();
            // HTTP dispatch rebuilds the origins from the configured sources.
            // Edits to the computed startup origins belong to the initial context.
            request
                .trusted_origins
                .clone_from(&request_config.trusted_origins);
            if request.dynamic_base_url.is_some() && request.base_url == config.base_url {
                request.base_url.clone_from(&request_config.base_url);
            }
            dynamic_count = request
                .dynamic_base_url
                .as_ref()
                .map_or(0, |dynamic| dynamic.trusted_origins().len());
            request_config = Arc::new(request);
            config = Arc::clone(&init_context.config);
        }
        // Request resolution prepends the dynamic policy before the configured list.
        let startup_environment_origins =
            environment_origins.start + dynamic_count..environment_origins.end + dynamic_count;
        register_field_policies(&mut init_context, &config, &self.plugins);
        register_openapi(&mut init_context, &config, &self.plugins);
        let openapi = init_context
            .extensions
            .get::<OpenApiRegistry>()
            .ok_or_else(|| AuthError::internal("OpenAPI registry initialization failed"))?;
        let endpoints = super::endpoint_registry::EndpointRegistry::compile(&self.plugins);
        let route_patterns =
            super::route_pattern::RoutePatterns::compile(&self.plugins, &openapi, &endpoints);

        let store = init_context.database_with_registered_transforms();
        if !store.supports_schema_check() {
            let adapter = store.schema_adapter_id();
            let message = || {
                format!(
                    "Schema validation is not available for adapter \"{adapter}\". Skipping schema validation. Database operations will proceed normally."
                )
            };
            match config.advanced.database.validate_schema {
                Some(true) => tracing::warn!("{}", message()),
                None => tracing::debug!("{}", message()),
                Some(false) => {}
            }
        }
        let init_parts = init_context.into_parts();
        let session_manager = SessionManager::new(Arc::clone(&config), Arc::clone(&store));
        let mut context = AuthContext::with_metadata(
            Arc::clone(&config),
            Arc::clone(&store),
            init_parts.metadata,
        )
        .with_extensions(init_parts.extensions);
        context.email_provider = init_parts.email_provider;

        let body_limit = self.body_limit_config.unwrap_or_default();
        let request_protection =
            CsrfMiddleware::new(self.csrf_config.unwrap_or_default(), Arc::clone(&config));
        let mut rate_limit = self.rate_limit_config.unwrap_or_default();
        if rate_limit.storage.is_none()
            && let Some(cache) = &config.session.secondary_storage
        {
            rate_limit.storage = Some(Arc::new(alibi_core::CacheRateLimitStorage::new(
                cache.clone(),
            )));
        }
        // Transport and application request middleware precede router resolution.
        let transport_middlewares: Vec<Box<dyn Middleware>> = vec![
            Box::new(BodyLimitMiddleware::new(body_limit.clone())),
            Box::new(
                RateLimitMiddleware::new(rate_limit)
                    .with_base_path(config.base_path.clone())
                    .with_database_ids(config.advanced.database.clone())
                    .with_plugin_rules(
                        self.plugins
                            .iter()
                            .flat_map(|plugin| plugin.rate_limits())
                            .collect(),
                    ),
            ),
        ];
        let cors = CorsMiddleware::new(self.cors_config.unwrap_or_default());

        if self.telemetry.is_enabled() {
            self.telemetry
                .publish(crate::telemetry::TelemetryEvent::new(
                    "init",
                    serde_json::json!({
                        "libraryVersion": env!("CARGO_PKG_VERSION"),
                        "runtime": "rust",
                        "platform": std::env::consts::OS,
                        "architecture": std::env::consts::ARCH,
                        "plugins": self.plugins.iter().map(|plugin| plugin.name()).collect::<Vec<_>>(),
                    }),
                ))
                .await;
        }

        Ok(Alibi {
            telemetry: self.telemetry,
            config: request_config,
            startup_environment_origins,
            schema_tables: self
                .plugins
                .iter()
                .flat_map(|plugin| plugin.schema_tables())
                .collect(),
            plugins: self.plugins,
            transport_middlewares,
            middlewares: self.custom_middlewares,
            cors,
            request_protection,
            body_limit,
            store,
            session_manager,
            context,
            openapi,
            endpoints,
            route_patterns,
            endpoint_hooks: self.endpoint_hooks,
            api_error_handler: self.api_error_handler,
        })
    }

    /// Resolve the published deployment default once, before exposing config
    /// to any plugin. A SQL user store is still a server store even when the
    /// session policy suppresses durable session rows.
    fn resolve_oauth_state_strategy(&mut self) {
        if self.config.account.store_state_strategy == alibi_core::OAuthStateStrategy::Automatic {
            self.config.account.store_state_strategy =
                if self.has_external_store || self.config.session.secondary_storage.is_some() {
                    alibi_core::OAuthStateStrategy::Database
                } else {
                    alibi_core::OAuthStateStrategy::Cookie
                };
        }
    }

    async fn resolve_trusted_providers(&mut self) -> AuthResult<()> {
        let linking = &mut self.config.account.account_linking;
        if let Some(resolver) = &linking.trusted_providers_resolver {
            linking.trusted_providers = resolver
                .resolve(None)
                .await?
                .into_iter()
                .filter(|provider| !provider.is_empty())
                .collect();
        } else {
            linking
                .trusted_providers
                .retain(|provider| !provider.is_empty());
        }
        Ok(())
    }

    /// Core modules exist on every instance. Explicit modules keep their own
    /// configuration and priority; defaults never enable credential login.
    fn install_core_plugins(&mut self) {
        let defaults: Vec<Box<dyn AuthPlugin<S>>> = vec![
            Box::new(alibi_plugins::SessionManagementPlugin::new()),
            Box::new(
                alibi_plugins::EmailPasswordPlugin::new()
                    .enabled(false)
                    .enable_username(false),
            ),
            Box::new(alibi_plugins::PasswordManagementPlugin::new()),
            Box::new(alibi_plugins::EmailVerificationPlugin::new()),
            Box::new(alibi_plugins::AccountManagementPlugin::new()),
            Box::new(alibi_plugins::OAuthPlugin::new()),
            Box::new(alibi_plugins::UserManagementPlugin::new()),
        ];
        for plugin in defaults {
            if !self
                .plugins
                .iter()
                .any(|installed| installed.name() == plugin.name())
            {
                self.plugins.push(plugin);
            }
        }
    }
}

fn resolve_environment_secrets(config: &mut AuthConfig) -> AuthResult<()> {
    use alibi_core::ManagedSecrets;

    if config.managed_secrets.is_some() {
        return Ok(());
    }

    if config.secret.is_empty() {
        config.secret = ["BETTER_AUTH_SECRET", "AUTH_SECRET"]
            .into_iter()
            .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
            .unwrap_or_default();
    }

    let managed = std::env::var("BETTER_AUTH_SECRETS").ok();
    if let Some(entries) = ManagedSecrets::parse_env_entries(managed.as_deref())? {
        config.managed_secrets =
            Some(ManagedSecrets::from_ordered_entries(entries)?.with_legacy_secret(&config.secret));
    }
    Ok(())
}

fn resolve_static_mount(config: &mut AuthConfig) -> AuthResult<()> {
    config.resolved_auth_url = None;
    if config.dynamic_base_url.is_some() {
        return Ok(());
    }
    let configured = (!config.base_url.is_empty()).then_some(config.base_url.as_str());
    let Some(base) =
        alibi_core::config::resolve_static_base_url(configured, "", None, true, false)?
    else {
        if config
            .advanced
            .cross_sub_domain_cookies
            .as_ref()
            .is_some_and(|settings| settings.domain.is_empty())
        {
            return Err(AuthError::config(
                "baseURL is required when crossSubdomainCookies are enabled.",
            ));
        }
        let secure = std::env::var("NODE_ENV").is_ok_and(|value| value == "production");
        config.session.cookie_secure = secure;
        // Request-based URL resolution retains the cookies created at startup.
        config.advanced.use_secure_cookies.get_or_insert(secure);
        return Ok(());
    };
    let auth_url = alibi_core::config::resolve_static_base_url(
        Some(&base),
        &config.base_path,
        None,
        false,
        false,
    )?;
    let url = url::Url::parse(&base).map_err(|error| AuthError::config(error.to_string()))?;
    if configured.is_none() {
        config.session.cookie_secure = url.scheme() == "https";
    }
    let mount = url.path().trim_end_matches('/');
    if !mount.is_empty() {
        mount.clone_into(&mut config.base_path);
    }
    config.base_url = url.origin().ascii_serialization();
    if let Some(auth_url) = auth_url {
        config.set_resolved_auth_url(auth_url);
    }
    Ok(())
}

fn log_endpoint_conflicts<S: AuthSchema>(plugins: &[Box<dyn AuthPlugin<S>>]) {
    use alibi_core::HttpMethod;

    #[derive(Default)]
    struct Registrations {
        plugins: Vec<&'static str>,
        methods: Vec<(HttpMethod, usize)>,
        entries: usize,
    }

    let mut paths: Vec<(String, Registrations)> = Vec::new();
    for plugin in plugins {
        let mut routes: Vec<(String, HttpMethod)> = plugin
            .routes()
            .into_iter()
            .map(|route| (route.context_path.unwrap_or(route.path), route.method))
            .collect();
        let logical_routes: Vec<_> = plugin
            .server_endpoints()
            .into_iter()
            .filter_map(|endpoint| Some((endpoint.path?, endpoint.method)))
            .filter(|route| !routes.contains(route))
            .collect();
        routes.extend(logical_routes);
        for (path, method) in routes {
            let index = paths.iter().position(|(existing, _)| existing == &path);
            let registrations = if let Some(index) = index {
                &mut paths[index].1
            } else {
                paths.push((path, Registrations::default()));
                &mut paths.last_mut().expect("path was just added").1
            };
            registrations.entries += 1;
            if let Some((_, count)) = registrations
                .methods
                .iter_mut()
                .find(|(name, _)| *name == method)
            {
                *count += 1;
            } else {
                registrations.methods.push((method, 1));
            }
            if !registrations.plugins.contains(&plugin.name()) {
                registrations.plugins.push(plugin.name());
            }
        }
    }
    let conflicts: Vec<_> = paths
        .into_iter()
        .filter_map(|(path, registrations)| {
            let wildcard = registrations.entries > 1
                && registrations
                    .methods
                    .iter()
                    .any(|(method, _)| *method == HttpMethod::Wildcard);
            let conflicts: Vec<_> = registrations
                .methods
                .iter()
                .filter_map(|(method, count)| (wildcard || *count > 1).then_some(method.as_str()))
                .collect();
            (!conflicts.is_empty()).then(|| {
                format!(
                    "  - \"{path}\" [{}] used by plugins: {}",
                    conflicts.join(", "),
                    registrations.plugins.join(", ")
                )
            })
        })
        .collect();
    if !conflicts.is_empty() {
        tracing::error!(
            "Endpoint path conflicts detected! Multiple plugins are trying to use the same endpoint paths with conflicting HTTP methods:\n{}\n\nTo resolve this, you can:\n\t1. Use only one of the conflicting plugins\n\t2. Configure the plugins to use different paths (if supported)\n\t3. Ensure plugins use different HTTP methods for the same path\n",
            conflicts.join("\n")
        );
    }
}

/// Authentication and every producer use the same initialized token name;
/// related-cookie overrides remain independently configured. The unprefixed
/// legacy name is retained before storing the resolved name, which keeps name
/// resolution stable across producers and request clones. The secure prefix
/// follows the cookie policy, so a configured one is dropped rather than
/// applied twice.
fn normalize_session_cookie_name(config: &mut AuthConfig) {
    if let Some(name) = config.session.cookie_name.strip_prefix("__Secure-") {
        config.session.cookie_name = name.to_owned();
    }
    if config
        .advanced
        .cookie_prefix
        .as_ref()
        .is_none_or(String::is_empty)
    {
        if !config.advanced.cookies.contains_key("session_token")
            && let Some(prefix) = config.session.cookie_name.strip_suffix(".session_token")
            && prefix != "better-auth"
        {
            config.advanced.cookie_prefix = Some(prefix.to_owned());
        }
        let entry = config
            .advanced
            .cookies
            .entry("session_token".into())
            .or_default();
        if entry.name.as_ref().is_none_or(String::is_empty) {
            entry.name = Some(config.session.cookie_name.clone());
        }
    }
    config.session.cookie_name =
        alibi_core::utils::cookie_utils::related_cookie_name(config, "session_token");
}

/// Merge plugin-declared session, user and account fields with the configured
/// ones, for both request parsing and adapter output.
fn register_field_policies<S: AuthSchema>(
    init_context: &mut AuthInitContext<S>,
    config: &AuthConfig,
    plugins: &[Box<dyn AuthPlugin<S>>],
) {
    use alibi_core::field_policy::{
        AccountFields, AdapterFieldPolicies, FieldConfigs, SessionAdapterFields, SessionFields,
        UserFields,
    };

    let mut session_fields = SessionFields(config.session.additional_fields.clone());
    let mut session_adapter = FieldConfigs::new();
    let mut user_fields = SessionFields(config.user.additional_fields.clone());
    let mut user_adapter = FieldConfigs::new();
    let mut account_fields = SessionFields(config.account.additional_fields.clone());
    let mut account_adapter = FieldConfigs::new();
    for plugin in plugins {
        let fields = plugin.session_fields();
        session_adapter.extend(fields.clone());
        session_fields.0.extend(fields);
    }
    session_adapter.extend(config.session.additional_fields.clone());
    init_context
        .extensions
        .insert(SessionAdapterFields(Arc::new(session_adapter)));
    init_context.extensions.insert(session_fields);
    for plugin in plugins {
        let fields = plugin.user_fields();
        user_adapter.extend(fields.clone());
        user_fields.0.extend(fields);
        let fields = plugin.account_fields();
        account_adapter.extend(fields.clone());
        account_fields.0.extend(fields);
    }
    user_adapter.extend(config.user.additional_fields.clone());
    account_adapter.extend(config.account.additional_fields.clone());
    init_context.extensions.insert(UserFields(user_fields));
    init_context
        .extensions
        .insert(AccountFields(account_fields));
    init_context.extensions.insert(AdapterFieldPolicies {
        user: SessionAdapterFields(Arc::new(user_adapter)),
        account: SessionAdapterFields(Arc::new(account_adapter)),
    });
}

fn register_openapi<S: AuthSchema>(
    init_context: &mut AuthInitContext<S>,
    config: &AuthConfig,
    plugins: &[Box<dyn AuthPlugin<S>>],
) {
    let mut openapi = OpenApiRegistry::configured(S::openapi_models(), config);
    let core_routes = alibi_plugins::metadata::core_routes();
    let core_metadata = alibi_plugins::metadata::plugin_metadata("core", &core_routes);
    openapi.register("core", core_routes, core_metadata);
    for plugin in plugins {
        let routes = plugin.routes();
        let mut metadata = plugin.openapi_metadata(init_context);
        for route in &routes {
            let Some(key) = plugin.endpoint_key(&route.operation_id) else {
                continue;
            };
            if !super::endpoint_registry::is_builtin_key(key) && key != "__proto__" {
                continue;
            }
            // The upstream document collects each plugin against the base API.
            // A base-key replacement still supplies runtime metadata.
            if let Some((_, _, endpoint)) = metadata
                .endpoints
                .iter_mut()
                .find(|(method, path, _)| *method == route.method && *path == route.path)
            {
                endpoint.hidden |= !endpoint.native_extension;
            } else {
                metadata.endpoints.push((
                    route.method.clone(),
                    route.path.clone(),
                    alibi_core::openapi::OpenApiEndpoint {
                        hidden: true,
                        ..Default::default()
                    },
                ));
            }
        }
        openapi.register(plugin.name(), routes, metadata);
        openapi.register_fields("User", &plugin.user_fields());
        openapi.register_fields("Session", &plugin.session_fields());
        openapi.register_fields("Account", &plugin.account_fields());
    }
    init_context.extensions.insert(openapi);
}

impl<S: AuthSchema> Alibi<S> {
    /// Create a new `Alibi` builder.
    #[expect(
        clippy::new_ret_no_self,
        reason = "returns AuthBuilder by design — builder pattern entry point"
    )]
    #[must_use]
    pub fn new(config: AuthConfig) -> AuthBuilder<S> {
        AuthBuilder::new(config)
    }

    /// Get the shared auth store used by Better Auth.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn AuthStore<S>> {
        &self.store
    }
}

impl AuthBuilder<crate::store::StatelessSchema> {
    /// Build with an in-memory adapter and ordinary server-side sessions.
    #[must_use]
    pub fn in_memory(config: AuthConfig) -> Self {
        let store = crate::store::StatelessStore::with_in_memory_sessions(
            config.advanced.database.default_find_many_limit,
        )
        .with_find_many_page_limit(config.advanced.database.find_many_limit())
        .with_database_id_policy(config.advanced.database.clone())
        .with_sso_provider_fields(config.advanced.database.sso_provider_fields.clone())
        .with_verification_config(config.verification.clone())
        .with_database_instrumentation(config.experimental.instrumentation.enabled);
        Self::new(config).store(store)
    }

    /// Build with in-memory user and account records. When secondary storage is
    /// configured, it serves sessions and verification. Otherwise sessions use
    /// the authenticated cookie cache.
    #[must_use]
    pub fn without_database(mut config: AuthConfig) -> Self {
        if let Some(cache) = &config.session.secondary_storage {
            if config.verification.secondary_storage.is_none() {
                config.verification.secondary_storage = Some(cache.clone());
            }
        } else {
            config.session = config.session.stateless();
        }
        config.account.store_account_cookie = true;
        let limit = config.advanced.database.default_find_many_limit;
        let store =
            if config.session.secondary_storage.is_some() && config.session.store_in_database {
                crate::store::StatelessStore::with_in_memory_sessions(limit)
            } else {
                crate::store::StatelessStore::with_find_many_limit(limit)
            }
            .with_find_many_page_limit(config.advanced.database.find_many_limit())
            .with_database_id_policy(config.advanced.database.clone())
            .with_sso_provider_fields(config.advanced.database.sso_provider_fields.clone())
            .with_verification_config(config.verification.clone())
            .with_database_instrumentation(config.experimental.instrumentation.enabled);
        let store = if config.session.secondary_storage.is_some() {
            store.with_preserved_user_field_presence()
        } else {
            store
        };
        let mut builder = Self::new(config).store(store);
        builder.has_external_store = false;
        builder
    }
}
