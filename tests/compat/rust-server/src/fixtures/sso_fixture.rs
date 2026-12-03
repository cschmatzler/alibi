//! Paired SSO controls call real operations and read the durable adapter.
use crate::TestSchema;
use alibi::{AuthBuilder,AuthConfig,AuthResult,Alibi};
use alibi::plugins::{EmailPasswordPlugin,SessionManagementPlugin,SsoPlugin,SsoConfig};
use alibi::seaorm::DatabaseConnection;
use axum::{Router,Json,http::StatusCode,routing::post,response::IntoResponse};
use std::sync::Arc;
#[path = "sso_discovery_utilities.rs"]
mod discovery_utilities;
#[path="../../../../support/sso_oidc_peer.rs"]mod oidc_peer;
#[path="../../../../support/sso_saml_grant.rs"]mod saml_grant;
#[path="../../../../support/sso_validation_policy.rs"]mod validation_policy;
#[path="../../../../support/sso_configured_providers.rs"]mod configured_providers;
#[path="../../../../support/sso_key_resolver.rs"]mod key_resolver;
#[path="../../../../support/sso_provisioning_policy.rs"]mod provisioning_policy;
#[path="../../../../support/sso_mutation_policy.rs"]mod mutation_policy;
#[path="../../../../support/sso_user_resolution_policy.rs"]mod resolution_policy;
#[path="../../../../support/sso_provider_limit_policy.rs"]mod limit_policy;
#[path="../../../../support/sso_signing_policy.rs"]mod signing_policy;
#[path="../../../../support/sso_encryption_policy.rs"]mod encryption_policy;
#[path="../../../../support/sso_storage_schema.rs"]mod storage_schema;
#[path="../../../../support/sso_additional_fields.rs"]mod additional_fields;
async fn instance(config:&AuthConfig,database:&DatabaseConnection,mode:&str,dns:std::net::SocketAddr,policy:&validation_policy::Policy,idp_base:&str,keys:&key_resolver::Policy,provisioning:&provisioning_policy::Policy,mutation:&mutation_policy::Policy,resolution:&resolution_policy::Policy,limits:&limit_policy::Policy)->AuthResult<Alibi<TestSchema>> {
 let mut configured=config.clone();
 if mode == "oidc-cookie" {
     configured.account.store_state_strategy = alibi::OAuthStateStrategy::Cookie;
 }
 if mode=="storage-domain-swap" {storage_schema::configure_domain_swapped(&mut configured);}if mode=="storage-swap" {storage_schema::configure_swapped(&mut configured);}if mode=="field-callbacks" {additional_fields::configure_callbacks(&mut configured);}if mode=="additional-fields" {additional_fields::configure(&mut configured);}if mode=="storage-schema" {storage_schema::configure(&mut configured);}if mode=="domain" {configured.account.account_linking.require_local_email_verified=false;}if mode=="validation" {configured.user_validation=Some(Arc::new(policy.clone()));}let config=configured;
 let store=crate::backend::store::<TestSchema>(config.clone(),database.clone());let store=if mode=="user-resolution" {store.hook(resolution.clone())}else{store};let builder=AuthBuilder::<TestSchema>::new(config.clone()).store(store).plugin(EmailPasswordPlugin::new()).plugin(SessionManagementPlugin::new());let builder=if mode.starts_with("org-") {builder.plugin(alibi::plugins::OrganizationPlugin::new())}else{builder};let builder=if mode.starts_with("org-domain"){builder.plugin(alibi::plugins::OAuthPlugin::new().add_provider("gitlab",alibi::plugins::oauth::OAuthProvider::gitlab_with_issuer("enterprise-client","stored-secret",idp_base)))}else{builder};builder.plugin(SsoPlugin::with_config(SsoConfig{saml_encryption_policy:encryption_policy::policy(mode),saml_signing_policy:signing_policy::policy(mode),saml_idp_initiated_callback_url:mode.starts_with("idp-global-").then(||if mode.contains("relative"){"/global-complete".into()}else if mode.contains("absolute"){format!("{}/global-complete",config.base_url.trim_end_matches('/'))}else{"https://untrusted.example.test/hijack".into()}),saml_allow_idp_initiated:mode=="idp-initiated"||(mode.starts_with("idp-global-")&&mode.ends_with("true")),resolve_providers_limit:(mode=="provider-limits").then(||alibi::plugins::SsoProviderLimit(Arc::new(limits.clone()))),resolve_user:(mode=="user-resolution").then(||alibi::plugins::SsoResolver::new::<TestSchema>(Arc::new(resolution.clone()))),guard_provider_mutation:(mode=="mutation-guard").then(||alibi::plugins::SsoMutationGuard::new::<TestSchema>(Arc::new(mutation.clone()))),organization_provisioning:alibi::plugins::SsoOrganizationProvisioning{get_role:matches!(mode,"org-dynamic"|"org-disabled"|"org-invitation"|"org-domain-role").then(||alibi::plugins::SsoRoleResolver(Arc::new(provisioning.clone()))),disabled:matches!(mode,"org-disabled"|"org-domain-disabled"),default_role:if mode=="org-admin"{"admin"}else{"member"}.into()},provision_user:matches!(mode,"provisioning"|"provisioning-every").then(||alibi::plugins::SsoProvisioner(Arc::new(provisioning.clone()))),provision_user_on_every_login:mode=="provisioning-every",resolve_private_key:(matches!(mode,"key-resolver"|"configured-jwt-precedence")).then(||alibi::plugins::SsoKeyResolver(Arc::new(keys.clone()))),default_providers:if mode=="configured-jwt-jwk" {configured_providers::jwt_jwk_provider(idp_base)}else if matches!(mode,"configured-jwt"|"configured-jwt-missing"|"configured-jwt-precedence") {configured_providers::jwt_provider(idp_base,mode!="configured-jwt-missing")}else if mode=="configured" {configured_providers::providers(idp_base)}else if mode=="configured-changed" {configured_providers::changed_providers(idp_base)}else{Vec::new()},disable_implicit_sign_up:mode=="no-signup",trust_email_verified:mode=="trusted-claims",saml_enable_single_logout:matches!(mode,"slo"|"signed-slo"|"signed-request-slo"),saml_want_logout_response_signed:mode=="signed-slo",saml_want_logout_request_signed:mode=="signed-request-slo",redirect_uri:(mode=="shared").then(||"/sso/callback".into()),domain_verification:matches!(mode,"storage-schema"|"storage-swap"|"storage-domain-swap"|"domain"|"configured"|"configured-changed")||mode.starts_with("org-domain"),domain_verification_dns_servers:vec![dns],..Default::default()})).build().await
}
pub(crate) async fn router(config:&AuthConfig,database:DatabaseConnection)->AuthResult<Router> {
 let idp=oidc_peer::start().await;let config=config.clone().trusted_origin(&idp.base);let dns=super::sso_dns_fixture::start().await;
 let policy=validation_policy::Policy::default();let keys=key_resolver::Policy::default();let provisioning=provisioning_policy::Policy::default();let mutation=mutation_policy::Policy::default();let resolution=resolution_policy::Policy::default();let limits=limit_policy::Policy::default();
 let storage_database=alibi::seaorm::sea_orm::Database::connect(crate::sqlite_fixture::options()).await.map_err(|error|alibi::AuthError::internal(error.to_string()))?;
 let mut storage_config=config.clone();storage_schema::configure(&mut storage_config);
 let storage_store=crate::backend::store::<TestSchema>(storage_config,storage_database.clone());alibi::store::SchemaMigrator::migrate(&storage_store).await?;
 let additional_database=alibi::seaorm::sea_orm::Database::connect(crate::sqlite_fixture::options()).await.map_err(|error|alibi::AuthError::internal(error.to_string()))?;
 let mut additional_config=config.clone();additional_fields::configure(&mut additional_config);
 let additional_store=crate::backend::store::<TestSchema>(additional_config,additional_database.clone());alibi::store::SchemaMigrator::migrate(&additional_store).await?;
 let callback_database=alibi::seaorm::sea_orm::Database::connect(crate::sqlite_fixture::options()).await.map_err(|error|alibi::AuthError::internal(error.to_string()))?;
 let mut callback_config=config.clone();additional_fields::configure_callbacks(&mut callback_config);
 let callback_store=crate::backend::store::<TestSchema>(callback_config,callback_database.clone());alibi::store::SchemaMigrator::migrate(&callback_store).await?;
 let swapped_database=alibi::seaorm::sea_orm::Database::connect(crate::sqlite_fixture::options()).await.map_err(|error|alibi::AuthError::internal(error.to_string()))?;
 let mut swapped_config=config.clone();storage_schema::configure_swapped(&mut swapped_config);
 let swapped_store=crate::backend::store::<TestSchema>(swapped_config,swapped_database.clone());alibi::store::SchemaMigrator::migrate(&swapped_store).await?;
 let domain_swapped_database=alibi::seaorm::sea_orm::Database::connect(crate::sqlite_fixture::options()).await.map_err(|error|alibi::AuthError::internal(error.to_string()))?;
 let mut domain_swapped_config=config.clone();storage_schema::configure_domain_swapped(&mut domain_swapped_config);
 let domain_swapped_store=crate::backend::store::<TestSchema>(domain_swapped_config,domain_swapped_database.clone());alibi::store::SchemaMigrator::migrate(&domain_swapped_store).await?;
 let mut auths=std::collections::HashMap::from([
 ("storage-domain-swap",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&domain_swapped_database,"storage-domain-swap",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("storage-swap",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&swapped_database,"storage-swap",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("field-callbacks",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&callback_database,"field-callbacks",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("additional-fields",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&additional_database,"additional-fields",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("storage-schema",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&storage_database,"storage-schema",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("idp-initiated",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"idp-initiated",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("provider-limits",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"provider-limits",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("user-resolution",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"user-resolution",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("mutation-guard",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"mutation-guard",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-domain",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-domain",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-domain-role",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-domain-role",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-domain-disabled",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-domain-disabled",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),

 ("org-dynamic",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-dynamic",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-invitation",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-invitation",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),

 ("org-default",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-default",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-admin",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-admin",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("org-disabled",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"org-disabled",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),

 ("provisioning",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"provisioning",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("provisioning-every",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"provisioning-every",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),

 ("key-resolver",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"key-resolver",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured-jwt-jwk",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured-jwt-jwk",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured-jwt-precedence",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured-jwt-precedence",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured-jwt",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured-jwt",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured-jwt-missing",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured-jwt-missing",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured-changed",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured-changed",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("configured",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"configured",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("no-signup",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"no-signup",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("validation",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"validation",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("trusted-claims",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"trusted-claims",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("default",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"default",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("oidc-cookie",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"oidc-cookie",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("shared",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"shared",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("signed-request-slo",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"signed-request-slo",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("signed-slo",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"signed-slo",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("slo",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"slo",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))),
 ("domain",Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,"domain",dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?))))]);
 for mode in ["idp-global-relative-true","idp-global-relative-false","idp-global-absolute-true","idp-global-absolute-false","idp-global-unsafe-true","idp-global-unsafe-false"] { _=auths.insert(mode,Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,mode,dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))); }
 for mode in ["algorithm-strict","algorithm-reject","algorithm-override","algorithm-empty"] { _=auths.insert(mode,Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,mode,dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))); }
 for mode in ["encrypted-deprecated-data-reject","encrypted-deprecated-data-allow","encrypted-deprecated-data-warn","encrypted-deprecated-data-override","encrypted-policy-key-denied","encrypted-policy-data-denied","encrypted-policy-key-allowed","encrypted-policy-data-allowed","encrypted-policy-key-empty","encrypted-policy-data-empty","encrypted-policy-outer-key-denied"] { _=auths.insert(mode,Arc::new(tokio::sync::Mutex::new(Arc::new(instance(&config,&database,mode,dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await?)))); }
 let auths=Arc::new(auths);
 Ok(Router::new().route("/__test/server-api/sso",post(move|Json(input):Json<serde_json::Value>|{
 let mode=if input["mode"]=="oidc-cookie" {"oidc-cookie"}else if input["mode"]=="storage-domain-swap" {"storage-domain-swap"}else if input["mode"]=="storage-swap" {"storage-swap"}else if input["mode"]=="field-callbacks" {"field-callbacks"}else if input["mode"]=="additional-fields" {"additional-fields"}else if input["mode"]=="storage-schema" {"storage-schema"}else if input["mode"]=="encrypted-deprecated-data-reject" {"encrypted-deprecated-data-reject"}else if input["mode"]=="encrypted-deprecated-data-allow" {"encrypted-deprecated-data-allow"}else if input["mode"]=="encrypted-deprecated-data-warn" {"encrypted-deprecated-data-warn"}else if input["mode"]=="encrypted-deprecated-data-override" {"encrypted-deprecated-data-override"}else if input["mode"]=="encrypted-policy-key-denied" {"encrypted-policy-key-denied"}else if input["mode"]=="encrypted-policy-data-denied" {"encrypted-policy-data-denied"}else if input["mode"]=="encrypted-policy-key-allowed" {"encrypted-policy-key-allowed"}else if input["mode"]=="encrypted-policy-data-allowed" {"encrypted-policy-data-allowed"}else if input["mode"]=="encrypted-policy-key-empty" {"encrypted-policy-key-empty"}else if input["mode"]=="encrypted-policy-data-empty" {"encrypted-policy-data-empty"}else if input["mode"]=="encrypted-policy-outer-key-denied" {"encrypted-policy-outer-key-denied"}else if input["mode"]=="algorithm-strict" {"algorithm-strict"}else if input["mode"]=="algorithm-reject" {"algorithm-reject"}else if input["mode"]=="algorithm-override" {"algorithm-override"}else if input["mode"]=="algorithm-empty" {"algorithm-empty"}else if input["mode"]=="idp-global-relative-true" {"idp-global-relative-true"}else if input["mode"]=="idp-global-relative-false" {"idp-global-relative-false"}else if input["mode"]=="idp-global-absolute-true" {"idp-global-absolute-true"}else if input["mode"]=="idp-global-absolute-false" {"idp-global-absolute-false"}else if input["mode"]=="idp-global-unsafe-true" {"idp-global-unsafe-true"}else if input["mode"]=="idp-global-unsafe-false" {"idp-global-unsafe-false"}else if input["mode"]=="idp-initiated" {"idp-initiated"}else if input["mode"]=="provider-limits" {"provider-limits"}else if input["mode"]=="user-resolution" {"user-resolution"}else if input["mode"]=="mutation-guard" {"mutation-guard"}else if input["mode"]=="org-domain" {"org-domain"}else if input["mode"]=="org-domain-role" {"org-domain-role"}else if input["mode"]=="org-domain-disabled" {"org-domain-disabled"}else if input["mode"]=="org-dynamic" {"org-dynamic"}else if input["mode"]=="org-invitation" {"org-invitation"}else if input["mode"]=="org-default" {"org-default"}else if input["mode"]=="org-admin" {"org-admin"}else if input["mode"]=="org-disabled" {"org-disabled"}else if input["mode"]=="provisioning" {"provisioning"}else if input["mode"]=="provisioning-every" {"provisioning-every"}else if input["mode"]=="configured-jwt-jwk" {"configured-jwt-jwk"}else if input["mode"]=="configured-jwt-precedence" {"configured-jwt-precedence"}else if input["mode"]=="key-resolver" {"key-resolver"}else if input["mode"]=="configured-jwt" {"configured-jwt"}else if input["mode"]=="configured-jwt-missing" {"configured-jwt-missing"}else if input["mode"]=="configured-changed" {"configured-changed"}else if input["mode"]=="configured" {"configured"}else if input["mode"]=="no-signup" {"no-signup"}else if input["mode"]=="validation" {"validation"}else if input["mode"]=="trusted-claims" {"trusted-claims"}else if input["mode"]=="signed-request-slo" {"signed-request-slo"}else if input["mode"]=="signed-slo" {"signed-slo"}else if input["mode"]=="domain" {"domain"}else if input["mode"]=="shared" {"shared"}else if input["mode"]=="slo" {"slo"}else{"default"};let auth=auths.get(mode).unwrap().clone();let dns=dns.clone();let idp=idp.clone();let config=config.clone();let database=if mode=="storage-domain-swap" {domain_swapped_database.clone()}else if mode=="storage-swap" {swapped_database.clone()}else if mode=="field-callbacks" {callback_database.clone()}else if mode=="additional-fields" {additional_database.clone()}else if mode=="storage-schema" {storage_database.clone()}else{database.clone()};let policy=policy.clone();let keys=keys.clone();let provisioning=provisioning.clone();let mutation=mutation.clone();let resolution=resolution.clone();let limits=limits.clone();async move {
 if input["action"] == "discovery-utilities" {
     let probes = input["probes"].as_array().unwrap();
     let results = probes.iter().map(discovery_utilities::observe).collect::<AuthResult<Vec<_>>>();
     return match results {
         Ok(values) => Json(values).into_response(),
         Err(error) => error.into_response(),
     };
 }
 if input["action"] == "discovery-fetch-diagnostic" {
     return match discovery_utilities::fetch_diagnostic(&input, &idp.base).await {
         Ok(value) => Json(value).into_response(),
         Err(error) => error.into_response(),
     };
 }
 if input["action"] == "discover-oidc" {
     return match discovery_utilities::hydrate(&input["options"], &idp.base).await {
         Ok(value) => Json(value).into_response(),
         Err(error) => error.into_response(),
     };
 }
 if input["action"]=="field-collision" {
 let mut configured=config.clone();let mut field=alibi::field_policy::FieldConfig::new(serde_json::json!({"type":"string"}));field.field_name=input["physical"].as_str().map(str::to_owned);_=configured.advanced.database.sso_provider_fields.0.insert(input["name"].as_str().unwrap().into(),field);
 if input["mapped"].as_bool()==Some(true){configured.advanced.database.sso_provider=Some(alibi::config::SsoProviderDatabaseConfig{columns:[("domain".into(),"application_domain".into())].into_iter().collect(),..Default::default()});}
 let result=AuthBuilder::<TestSchema>::new(configured.clone()).store(crate::backend::store::<TestSchema>(configured,database)).plugin(SsoPlugin::new()).build().await;
 let error=match result {Ok(_)=>None,Err(alibi::AuthError::Config(message))=>Some(message),Err(error)=>Some(error.to_string())};
 return Json(serde_json::json!({"accepted":error.is_none(),"error":error})).into_response();
 }
 if input["action"]=="restart"{*auth.lock().await=Arc::new(instance(&config,&database,mode,dns.address,&policy,&idp.base,&keys,&provisioning,&mutation,&resolution,&limits).await.unwrap());return Json(serde_json::json!({"restarted":true})).into_response();}
 let auth=auth.lock().await.clone();
 if input["action"]=="storage-state" {
 use alibi::seaorm::sea_orm::{ConnectionTrait,Statement};
 let tables=database.query_all_raw(Statement::from_string(database.get_database_backend(),"SELECT name FROM sqlite_master WHERE type='table'")).await.unwrap();
 let custom=tables.iter().any(|row|row.try_get::<String>("","name").unwrap()=="application_sso_provider");
 let default=tables.iter().any(|row|row.try_get::<String>("","name").unwrap()=="ssoProvider");
 let rows=if custom {database.query_all_raw(Statement::from_string(database.get_database_backend(),format!("SELECT id,{} AS application_issuer,{} AS application_domain,application_provider,application_owner,application_org,{} AS application_oidc,application_saml,application_verified FROM application_sso_provider ORDER BY application_provider",if mode=="storage-domain-swap" {"domain"}else if mode=="storage-swap" {"oidcConfig"}else{"application_issuer"},if mode=="storage-domain-swap" {"issuer"}else{"application_domain"},if mode=="storage-swap" {"issuer"}else{"application_oidc"}))).await.unwrap().iter().map(|row|serde_json::json!({"id":row.try_get::<String>("","id").unwrap(),"issuer":row.try_get::<String>("","application_issuer").unwrap(),"domain":row.try_get::<String>("","application_domain").unwrap(),"providerId":row.try_get::<String>("","application_provider").unwrap(),"userId":row.try_get::<Option<String>>("","application_owner").unwrap(),"organizationId":row.try_get::<Option<String>>("","application_org").unwrap(),"oidcConfig":row.try_get::<Option<String>>("","application_oidc").unwrap(),"samlConfig":row.try_get::<Option<String>>("","application_saml").unwrap(),"domainVerified":row.try_get::<Option<bool>>("","application_verified").unwrap()})).collect::<Vec<_>>()}else{vec![]};
 return Json(serde_json::json!({"customTableExists":custom,"defaultTableExists":default,"rows":rows})).into_response();
 }

 if input["action"]=="limit-policy" {*limits.limit.lock().unwrap()=input["limit"].as_f64().unwrap();limits.events.lock().unwrap().clear();return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="limit-events" {return Json(limits.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="user-exists" {return Json(auth.store().get_user_by_email(&alibi::utils::json::JsString::from(input["email"].as_str().unwrap())).await.unwrap().is_some()).into_response();}
 if input["action"]=="resolution-policy" {*resolution.decision.lock().unwrap()=input["decision"].clone();resolution.deny_sessions.store(input["denySessions"].as_bool().unwrap_or(false),std::sync::atomic::Ordering::SeqCst);resolution.fail_after_user.store(input["failAfterUser"].as_bool().unwrap_or(false),std::sync::atomic::Ordering::SeqCst);if input["clear"].as_bool()==Some(true){resolution.events.lock().unwrap().clear();}return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="resolution-events" {return Json(resolution.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="mutation-policy" {mutation.denied.store(input["denied"].as_bool().unwrap_or(false),std::sync::atomic::Ordering::SeqCst);if input["clear"].as_bool()==Some(true){mutation.events.lock().unwrap().clear();}return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="mutation-events" {return Json(mutation.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="role-reset" {provisioning.roles.lock().unwrap().clear();return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="role-events" {return Json(provisioning.roles.lock().unwrap().clone()).into_response();}
 if input["action"]=="member-row" {let row=auth.store().get_member(input["organizationId"].as_str().unwrap(),input["userId"].as_str().unwrap()).await.unwrap();return Json(row.map(|row|serde_json::json!({"id":row.id,"userId":row.user_id,"organizationId":row.organization_id,"role":row.role}))).into_response();}
 if input["action"]=="provisioning-reset" {provisioning.events.lock().unwrap().clear();return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="provisioning-events" {return Json(provisioning.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="key-reset" {keys.events.lock().unwrap().clear();keys.enabled.store(true,std::sync::atomic::Ordering::SeqCst);return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="key-enabled" {keys.enabled.store(input["enabled"].as_bool().unwrap(),std::sync::atomic::Ordering::SeqCst);return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="key-events" {return Json(keys.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="validation-reset" {policy.events.lock().unwrap().clear();policy.deny_returning.store(false,std::sync::atomic::Ordering::SeqCst);return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="validation-deny" {policy.deny_returning.store(input["enabled"].as_bool().unwrap(),std::sync::atomic::Ordering::SeqCst);return Json(serde_json::json!({"configured":true})).into_response();}
 if input["action"]=="validation-events" {return Json(policy.events.lock().unwrap().clone()).into_response();}
 if input["action"]=="sign-saml-logout" {return Json(serde_json::json!({"SAMLResponse":saml_grant::signed_logout(input["xml"].as_str().unwrap(),input["wrongKey"].as_bool().unwrap_or(false)).unwrap()})).into_response();}
 if input["action"]=="social-callback-http" {let mut request=alibi::AuthRequest::new(alibi::HttpMethod::Get,"/callback/gitlab");request.headers=serde_json::from_value(input["headers"].clone()).unwrap();request.set_query_pairs(serde_json::from_value::<std::collections::HashMap<String,String>>(input["query"].clone()).unwrap());return auth.handle_request(request).await.unwrap().into_response();}
 if input["action"]=="sign-out-http"{let mut request=alibi::AuthRequest::new(alibi::HttpMethod::Post,"/sign-out");request.headers=serde_json::from_value(input["headers"].clone()).unwrap();request.headers.insert("content-type".into(),"application/json".into());request.body=Some(b"{}".to_vec());return auth.handle_request(request).await.unwrap().into_response();}
 if input["action"]=="acs-http"||input["action"]=="slo-http"{
 let get=input["method"]=="GET";let params=if get{&input["query"]}else{&input["body"]};
 let form=params.as_object().unwrap().iter().map(|(name,value)|(name.as_str(),value.as_str().unwrap())).collect::<Vec<_>>();
 let encoded=url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
 let mut request=alibi::AuthRequest::new(if get{alibi::HttpMethod::Get}else{alibi::HttpMethod::Post},format!("/sso/saml2/sp/{}/{}",if input["action"]=="slo-http"{"slo"}else{"acs"},input["params"]["providerId"].as_str().unwrap()));
 request.headers=input.get("headers").map(|headers|serde_json::from_value(headers.clone()).unwrap()).unwrap_or_default();
 if get{request.set_query_pairs(url::form_urlencoded::parse(encoded.as_bytes()).into_owned());}else{request.headers.insert("content-type".into(),"application/x-www-form-urlencoded".into());request.body=Some(encoded.into_bytes());}
 return auth.handle_request(request).await.unwrap().into_response();}

 if input["action"]=="saml-grant" {return Json(if input["unsupportedSignature"].as_bool()==Some(true){saml_grant::unsupported_signature_grant(input["authorization"].as_str().unwrap(),input["email"].as_str().unwrap(),input["wrongKey"].as_bool().unwrap_or(false))}else if input["unsolicited"].as_bool()==Some(true){saml_grant::unsolicited_grant(input["authorization"].as_str().unwrap(),input["email"].as_str().unwrap(),input["wrongKey"].as_bool().unwrap_or(false))}else if input.get("verified").is_some() {saml_grant::grant_with_verified(input["authorization"].as_str().unwrap(),input["email"].as_str().unwrap(),input["wrongKey"].as_bool().unwrap_or(false),input.get("verified").and_then(|value|value.as_array()).map(|values|values.iter().map(|value|value.as_str().unwrap()).collect::<Vec<_>>()).as_deref())} else {saml_grant::grant(input["authorization"].as_str().unwrap(),input["email"].as_str().unwrap(),input["wrongKey"].as_bool().unwrap_or(false))}.unwrap()).into_response();}
 if input["action"]=="idp" {*idp.profile.lock().unwrap()=input.get("profile").filter(|profile|profile.is_object()).cloned();*idp.discovery_case.lock().unwrap()=input["discoveryCase"].as_str().unwrap_or("valid").into();*idp.id_token_case.lock().unwrap()=input["idTokenCase"].as_str().unwrap_or("none").into();idp.exchanges.lock().unwrap().clear();if let Some(email)=input["email"].as_str(){*idp.email.lock().unwrap()=email.into();}return Json(serde_json::json!({"base":idp.base})).into_response();}
 if input["action"]=="idp-pause-token" {
     let paused = input["paused"] == true;
     let mut gate = idp.token_pause.lock().unwrap();
     if let Some(previous) = gate.take() { previous.notify_one(); }
     if paused { *gate = Some(Arc::new(tokio::sync::Notify::new())); }
     return Json(serde_json::json!({"paused": paused})).into_response();
 }
 if input["action"]=="idp-exchanges" {
     let exchanges = idp.exchanges.lock().unwrap();
     let code = input["code"].as_str();
     let selected: Vec<_> = exchanges.iter()
         .filter(|exchange| code.is_none_or(|code| exchange["form"]["code"] == code))
         .collect();
     return Json(selected).into_response();
 }

 if input["action"]=="dns-records" {
     *dns.records.lock().unwrap() = serde_json::from_value(input["records"].clone()).unwrap();
     if input["resetQueries"] == true {
         dns.queries.lock().unwrap().clear();
     }
     return Json(serde_json::json!({"configured":true})).into_response();
 }
 if input["action"]=="dns-queries"{return Json(dns.queries.lock().unwrap().clone()).into_response();}

 if input["action"]=="user-row" {
 use alibi::AuthUser as _;
 let row=auth.store().get_user_by_email(&alibi::utils::json::JsString::from(input["email"].as_str().unwrap())).await.unwrap();
 return Json(row.map(|row|serde_json::json!({"id":row.id(),"email":row.email()}))).into_response();
 }
 if input["action"]=="row" {
 let row=auth.store().get_sso_provider(input["providerId"].as_str().unwrap()).await.unwrap();
 let mut row=serde_json::to_value(row).unwrap();if !matches!(mode,"domain"|"storage-schema"|"storage-swap"|"storage-domain-swap") {if let Some(object)=row.as_object_mut(){_=object.remove("domainVerified");}}
 return Json(row).into_response();
 }
 if input["action"] == "seed-provider" {
     let provider = serde_json::from_value::<alibi::store::SsoProvider>(input["body"].clone());
     let Ok(provider) = provider else {
         return StatusCode::BAD_REQUEST.into_response();
     };
     return match auth.store().create_sso_provider(provider).await {
         Ok(_) => Json(true).into_response(),
         Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
     };
 }
 if input["action"] == "seed-replay-member" {
     let body = &input["body"];
     let member = alibi::CreateMember::new(
         body["organizationId"].as_str().unwrap(),
         body["userId"].as_str().unwrap(),
         body["role"].as_str().unwrap(),
     );
     let stored = auth.store().create_member_with_id(member, body["id"].as_str().unwrap().to_owned()).await;
     return Json(stored.is_ok()).into_response();
 }
 if input["action"] == "replay-account-providers" {
     use alibi::AuthAccount as _;
     let accounts = auth.store().get_user_accounts(input["userId"].as_str().unwrap()).await.unwrap();
     return Json(accounts.iter().map(|account| serde_json::json!({"providerId":account.provider_id(),"userId":account.user_id()})).collect::<Vec<_>>()).into_response();
 }
 if input["action"] == "seed-oidc-config" {
     let provider_id = input["providerId"].as_str().unwrap();
     let store = auth.store();
     let Some(row) = store.get_sso_provider(provider_id).await.unwrap() else {
         return Json(false).into_response();
     };
     let oidc_config = input["oidcConfig"].to_string();
     let updated = store.update_sso_provider(&row.id, provider_id, &move |existing| {
         let mut provider = existing.clone();
         provider.oidc_config = Some(oidc_config.clone());
         Ok(alibi::store::SsoProviderUpdate {
             provider,
             identity_changed: false,
             authentication_boundary_changed: false,
             additional_field_changes: Default::default(),
         })
     }).await.unwrap();
     return Json(updated.is_some()).into_response();
 }
 if input["action"] == "auth-state-count" {
     use alibi::seaorm::sea_orm::{ConnectionTrait, Statement};
     let statement = Statement::from_string(database.get_database_backend(),
         "SELECT COUNT(*) AS count FROM verification WHERE identifier LIKE 'auth-state:%'".to_owned());
     let row = database.query_one_raw(statement).await.unwrap().unwrap();
     return Json(row.try_get::<i64>("", "count").unwrap()).into_response();
 }
 if input["action"]=="proof" {
 use alibi::AuthVerification as _;
 let row=auth.store().get_latest_verification_by_identifier(input["identifier"].as_str().unwrap()).await.unwrap();
 return Json(row.map(|row|serde_json::json!({"id":row.id(),"identifier":row.identifier(),"value":row.value(),"expiresAt":row.expires_at()}))).into_response();
 }
 if input["action"] == "set-proof-value" {
     let row = auth.store().update_verification_by_identifier(
         input["identifier"].as_str().unwrap(),
         alibi::UpdateVerification {
             value: input["value"].as_str().map(str::to_owned),
             ..Default::default()
         },
     ).await.unwrap();
     return Json(row.is_some()).into_response();
 }
 if input["action"]=="expire-proof" {
 auth.store().update_verification_by_identifier(input["identifier"].as_str().unwrap(),alibi::UpdateVerification{expires_at:Some(chrono::Utc::now()-chrono::Duration::seconds(1)),..Default::default()}).await.unwrap();
 return Json(serde_json::json!({"expired":true})).into_response();
 }
 if input["action"]=="delete-fault" {
 use alibi::seaorm::sea_orm::ConnectionTrait;
 database.execute_unprepared(if input["enabled"]==true {"CREATE TRIGGER sso_delete_fault BEFORE DELETE ON \"ssoProvider\" BEGIN SELECT RAISE(ABORT, 'forced provider deletion failure'); END"}else{"DROP TRIGGER sso_delete_fault"}).await.unwrap();
 return Json(serde_json::json!({"enabled":input["enabled"]})).into_response();
 }
 if input["action"]=="create-account" {
 use alibi::AuthAccount as _;
 let body=&input["body"];
 let row=auth.store().create_account(alibi::CreateAccount{additional_fields:Default::default(),user_id:body["userId"].as_str().unwrap().into(),provider_id:body["providerId"].as_str().unwrap().into(),account_id:body["accountId"].as_str().unwrap().into(),access_token:None,refresh_token:None,id_token:None,access_token_expires_at:None,refresh_token_expires_at:None,scope:None,password:None}).await.unwrap();
 return Json(serde_json::json!({"id":row.id(),"userId":row.user_id(),"providerId":row.provider_id(),"accountId":row.account_id()})).into_response();
 }
 if input["action"]=="account-row" || input["action"]=="saml-account-row" || input["action"]=="id-token-account-row" || input["action"]=="oidc-grant-account-row" {
 use alibi::AuthAccount as _;
 let row=auth.store().get_account(input["providerId"].as_str().unwrap(),&alibi::utils::json::JsString::from(input["accountId"].as_str().unwrap())).await.unwrap();
 return Json(row.map(|row|{let mut output=serde_json::json!({"id":row.id(),"userId":row.user_id(),"providerId":row.provider_id(),"accountId":row.account_id()});if input["action"]=="id-token-account-row" {output["idToken"]=serde_json::json!(row.id_token());}if input["action"]=="oidc-grant-account-row" {
     output["scope"] = serde_json::json!(row.scope());
     output["hasAccessToken"] = serde_json::json!(row.access_token().is_some());
     output["accessTokenExpiresAt"] = serde_json::json!(row.access_token_expires_at());
     output["refreshTokenExpiresAt"] = serde_json::json!(row.refresh_token_expires_at());
 }if input["action"]=="saml-account-row" {output["accessToken"]=serde_json::json!(row.access_token());output["refreshToken"]=serde_json::json!(row.refresh_token());}output})).into_response();
 }
 let endpoint=if input["action"]=="sign-out-api"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("session-management","signOut")}else if input["action"]=="social-start"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("oauth","signInSocial").with_body(&input["body"]).unwrap()}else if input["action"]=="social-callback"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("oauth","callbackOAuth").with_params(&serde_json::json!({"id":"gitlab"})).unwrap().with_query(&input["query"]).unwrap()}else if matches!(input["action"].as_str(),Some("org-create"|"org-invite"|"org-role"|"org-add-member")) {let operation=match input["action"].as_str().unwrap(){"org-create"=>"createOrganization","org-invite"=>"createInvitation","org-add-member"=>"addMember",_=>"updateMemberRole"};alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("organization",operation).with_body(&input["body"]).unwrap()}else if input["action"]=="signup"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("email-password","signUpEmail").with_body(&input["body"]).unwrap()}else if input["action"]=="shared-callback"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","callbackSSOShared").with_query(&input["query"]).unwrap()}else if input["action"]=="sp-metadata"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","spMetadata").with_query(&input["query"]).unwrap()}else if input["action"]=="acs"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","acsEndpoint").with_params(&input["params"]).unwrap().with_body(&input["body"]).unwrap()}else if input["action"]=="initiate-slo"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","initiateSLO").with_params(&input["params"]).unwrap().with_body(&input["body"]).unwrap()}else if input["action"]=="slo"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","sloEndpoint").with_params(&input["params"]).unwrap().with_body(&input["body"]).unwrap()}else if input["action"]=="callback"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","callbackSSO").with_params(&input["params"]).unwrap().with_query(&input["query"]).unwrap()}else if input["action"]=="session"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("session-management","getSession")}else if input["action"]=="sign-in"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","signInSSO").with_body(&input["body"]).unwrap()}else if input["action"]=="verify-domain"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","verifyDomain").with_body(&input["body"]).unwrap()}else if input["action"]=="request-domain"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","requestDomainVerification").with_body(&input["body"]).unwrap()}else if input["action"]=="update"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","updateSSOProvider").with_body(&input["body"]).unwrap()}else if input["action"]=="delete"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","deleteSSOProvider").with_body(&input["body"]).unwrap()}else if input["action"]=="list"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","listSSOProviders")}else if input["action"]=="get"{alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("sso","getSSOProvider").with_query(&input["query"]).unwrap()}else{SsoPlugin::register_sso_provider_endpoint(&input["body"]).unwrap()};
 let result=auth.dispatch_endpoint(endpoint,alibi::endpoint::EndpointOptions{method:if input["action"]=="slo"{Some(alibi::HttpMethod::Post)}else{None},headers:input.get("headers").map(|headers|serde_json::from_value(headers.clone()).unwrap()),..Default::default()}).await;
 match result {
 Ok(output)=>output.into_response().unwrap().into_response(),
 Err(error)=>{if !alibi::endpoint::is_endpoint_api_error(&error.error){return alibi::AuthResponse::new(500).into_response();}let mut response=error.error.to_auth_response();if error.body_absent{response.body.clear();}if let Some(body)=error.body{response.body=serde_json::to_vec(&*body).unwrap();}if let Some(headers)=error.headers{for(name,value)in headers.iter(){response.headers.append(name,value);}}response.into_response()}
 }
 }
 })))
}
