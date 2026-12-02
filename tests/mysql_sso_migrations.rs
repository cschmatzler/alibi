#![cfg(all(feature = "seaorm-mysql", feature = "sqlx-sqlite"))]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "support/auth_interop.rs"]
mod shared;

use alibi::field_policy::FieldConfig;
use alibi::seaorm::{
    SeaOrmStore, sea_orm, store::__private_test_support::bundled_schema::BundledSchema,
};
use alibi::store::{SchemaMigrator, SsoProvider, SsoProviderStore, UserStore};
use alibi::{AuthConfig, AuthUser as _, CreateUser};
use serde_json::json;
use shared::{MysqlDatabase, TestResult};

#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL pointing to a disposable database"]
async fn mysql_migrates_sso_provider_field_types_and_safe_defaults() -> TestResult {
    let target = MysqlDatabase::new().await?;
    let pool = sea_orm::Database::connect(target.url()).await?;
    let mut config = AuthConfig::new(shared::SECRET);
    let baseline = SeaOrmStore::<BundledSchema>::new(config.clone(), pool.clone());
    baseline.migrate().await?;
    let owner = baseline
        .create_user(CreateUser::new().with_email("existing@mysql.example"))
        .await?;
    let existing = baseline
        .create_sso_provider(SsoProvider {
            id: "sso-1".into(),
            provider_id: "existing".into(),
            user_id: Some(owner.id().to_string()),
            issuer: "https://identity.example".into(),
            domain: "mysql.example".into(),
            organization_id: None,
            oidc_config: None,
            saml_config: None,
            domain_verified: None,
            additional_fields: Default::default(),
        })
        .await?;

    let fields = &mut config.advanced.database.sso_provider_fields.0;
    _ = fields.insert(
        "enabled".into(),
        FieldConfig {
            required: true,
            ..FieldConfig::new(json!({"type":"boolean"})).default_value(json!(true))
        },
    );
    _ = fields.insert(
        "labels".into(),
        FieldConfig::new(json!({"type":"object"})).field_name("labels_json"),
    );
    _ = fields.insert(
        "lastSync".into(),
        FieldConfig::new(json!({"type":"date"})).field_name("last_sync"),
    );
    let store = SeaOrmStore::<BundledSchema>::new(config.clone(), pool.clone());
    store.migrate().await?;
    store.migrate().await?;
    let row = store.get_sso_provider("existing").await?.unwrap();
    assert_eq!(row.id, existing.id);
    assert_eq!(row.additional_fields["enabled"], true);
    assert!(row.additional_fields["labels"].is_null());
    assert!(row.additional_fields["lastSync"].is_null());

    let mut text_config = config.clone();
    _ = text_config.advanced.database.sso_provider_fields.0.insert(
        "screenName".into(),
        FieldConfig {
            required: true,
            ..FieldConfig::new(json!({"type":"string"}))
                .field_name("screen_name")
                .default_value(json!("Alibi's \\ team"))
        },
    );
    let text_default = SeaOrmStore::<BundledSchema>::new(text_config, pool.clone());
    let error = text_default.migrate().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("column 'screen_name' can't have a default value")
    );

    _ = config.advanced.database.sso_provider_fields.0.insert(
        "requiredClaim".into(),
        FieldConfig {
            required: true,
            ..FieldConfig::new(json!({"type":"number"}))
        },
    );
    let unsafe_upgrade = SeaOrmStore::<BundledSchema>::new(config, pool.clone());
    let error = unsafe_upgrade.migrate().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Cannot add required column \"requiredClaim\" to populated table")
    );
    assert_eq!(
        store
            .get_sso_provider("existing")
            .await?
            .unwrap()
            .additional_fields,
        row.additional_fields
    );
    drop(unsafe_upgrade);
    drop(store);
    drop(baseline);
    pool.close().await?;
    target.cleanup().await
}

#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL pointing to a disposable database"]
async fn mysql_moves_sso_provider_columns_atomically_and_can_repeat_migration() -> TestResult {
    use alibi::config::SsoProviderDatabaseConfig;
    use alibi::seaorm::sea_orm::{ConnectionTrait as _, DbBackend, Statement};

    for table in ["ssoProvider", "provisioning_provider"] {
        let target = MysqlDatabase::new().await?;
        let pool = sea_orm::Database::connect(target.url()).await?;
        let mut config = AuthConfig::new(shared::SECRET);
        let baseline = SeaOrmStore::<BundledSchema>::new(config.clone(), pool.clone());
        baseline.migrate().await?;
        let owner = baseline
            .create_user(CreateUser::new().with_email("existing@mysql.example"))
            .await?;
        let expected = baseline
            .create_sso_provider(SsoProvider {
                id: "sso-1".into(),
                provider_id: "existing".into(),
                user_id: Some(owner.id().to_string()),
                issuer: "https://identity.example".into(),
                domain: "mysql.example".into(),
                organization_id: None,
                oidc_config: None,
                saml_config: None,
                domain_verified: None,
                additional_fields: Default::default(),
            })
            .await?;
        config.advanced.database.sso_provider = Some(SsoProviderDatabaseConfig {
            table_name: table.into(),
            columns: [
                ("issuer".into(), "domain".into()),
                ("domain".into(), "issuer".into()),
            ]
            .into(),
        });
        let store = SeaOrmStore::<BundledSchema>::new(config, pool.clone());
        let (first, second) = tokio::join!(store.migrate(), store.migrate());
        first?;
        second?;
        assert_eq!(store.get_sso_provider("existing").await?.unwrap(), expected);
        let physical = pool
            .query_one_raw(Statement::from_string(
                DbBackend::MySql,
                format!("SELECT `domain`, `issuer` FROM `{table}`"),
            ))
            .await?
            .unwrap();
        assert_eq!(
            physical.try_get::<String>("", "domain")?,
            "https://identity.example"
        );
        assert_eq!(physical.try_get::<String>("", "issuer")?, "mysql.example");
        drop(store);
        drop(baseline);
        pool.close().await?;
        target.cleanup().await?;
    }
    Ok(())
}
