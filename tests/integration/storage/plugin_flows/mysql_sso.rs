//! The native MySQL path must return provider postimages without SQL RETURNING.
use super::{ORIGIN, TestResult, body, call, cookies, request, signup};
use crate::storage::{Backend, SeaOrm};
use alibi::field_policy::FieldConfig;
use alibi::plugins::{EmailPasswordPlugin, SsoPlugin};
use alibi::seaorm::sea_orm::{ConnectionTrait as _, Database};
use alibi::{AuthBuilder, AuthConfig};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL pointing to a disposable database"]
async fn mysql_sso_mutations_preserve_stored_provider_fields() -> TestResult {
    let base = std::env::var("BETTER_AUTH_TEST_MYSQL_URL")?;
    let database = format!("alibi_sso_{}", uuid::Uuid::new_v4().simple());
    let mut url = url::Url::parse(&base)?;
    url.set_path(&format!("/{database}"));
    let admin = Database::connect(&base).await?;
    _ = admin
        .execute_unprepared(&format!(
            "CREATE DATABASE `{database}` CHARACTER SET utf8mb4"
        ))
        .await?;
    let connection = Database::connect(url.as_str()).await?;
    for statement in include_str!("../../../fixtures/mysql-source-schema.sql")
        .split(';')
        .filter(|sql| !sql.trim().is_empty())
    {
        _ = connection.execute_unprepared(statement).await?;
    }
    _ = connection.execute_unprepared(
        "ALTER TABLE `ssoProvider` ADD COLUMN `is_active` BOOLEAN, ADD COLUMN `details_json` JSON, ADD COLUMN `provisioned_at` TIMESTAMP(3)",
    ).await?;
    let mut config =
        AuthConfig::new("mysql-sso-fixture-secret-at-least-32-characters").base_url(ORIGIN);
    for (name, column, kind) in [
        ("active", "is_active", "boolean"),
        ("details", "details_json", "object"),
        ("provisionedAt", "provisioned_at", "date"),
    ] {
        _ = config.advanced.database.sso_provider_fields.0.insert(
            name.into(),
            FieldConfig::new(json!({ "type": kind })).field_name(column),
        );
    }
    let auth = AuthBuilder::new(config.clone())
        .store(<SeaOrm as Backend>::store(Arc::new(config), &connection))
        .plugin(EmailPasswordPlugin::new().enable_username(false))
        .plugin(SsoPlugin::new())
        .build()
        .await?;
    let owner = signup(&auth, "sso-owner@mysql.example").await;
    let cookie = cookies(&owner);
    let provider_id = "enterprise-mysql";
    let registered = call(&auth, request("/sso/register", Some(json!({
        "providerId": provider_id,
        "issuer": "https://idp.example.test",
        "domain": "original.example",
        "oidcConfig": { "clientId": "enterprise-client", "clientSecret": "fixture-secret", "skipDiscovery": true },
        "active": true,
        "details": { "kind": "directory" },
    })), &cookie), 200).await;
    let registered = body(&registered);
    assert_eq!(registered["userId"], body(&owner)["user"]["id"]);
    assert_eq!(registered["active"], true);
    assert_eq!(registered["details"], json!({ "kind": "directory" }));
    for input in [
        json!({ "providerId": provider_id, "domain": "updated.example", "active": false }),
        json!({ "providerId": provider_id, "domain": "updated.example", "active": false }),
    ] {
        let updated = call(
            &auth,
            request("/sso/update-provider", Some(input), &cookie),
            200,
        )
        .await;
        let updated = body(&updated);
        assert_eq!(updated["providerId"], provider_id);
        assert!(updated.get("id").is_none());
        assert_eq!(updated["domain"], "updated.example");
        assert_eq!(updated["active"], false);
        assert_eq!(updated["details"], registered["details"]);
    }
    let listed = call(&auth, request("/sso/providers", None, &cookie), 200).await;
    let listed = body(&listed);
    assert_eq!(listed["providers"].as_array().unwrap().len(), 1);
    assert_eq!(listed["providers"][0]["providerId"], provider_id);
    let mut stored = auth.store().get_sso_provider(provider_id).await?.unwrap();
    assert_eq!(Some(stored.id.as_str()), registered["id"].as_str());
    assert_eq!(stored.additional_fields["active"], false);
    assert_eq!(stored.additional_fields["details"], registered["details"]);
    assert_eq!(stored.additional_fields["provisionedAt"], serde_json::Value::Null);
    _ = connection.execute_unprepared(
        "UPDATE `ssoProvider` SET `provisioned_at` = '2026-03-04 05:06:07.089' WHERE `providerId` = 'enterprise-mysql'",
    ).await?;
    stored = auth.store().get_sso_provider(provider_id).await?.unwrap();
    assert_eq!(stored.additional_fields["provisionedAt"], "2026-03-04T05:06:07.089Z");
    let deleted = call(
        &auth,
        request(
            "/sso/delete-provider",
            Some(json!({ "providerId": provider_id })),
            &cookie,
        ),
        200,
    )
    .await;
    assert_eq!(body(&deleted), json!({ "success": true }));
    let listed = call(&auth, request("/sso/providers", None, &cookie), 200).await;
    assert_eq!(body(&listed)["providers"], json!([]));
    drop(auth);
    connection.close().await?;
    _ = admin
        .execute_unprepared(&format!("DROP DATABASE `{database}`"))
        .await?;
    admin.close().await?;
    Ok(())
}
