use super::*;
use alibi::{AuthError, AuthUser as _};
use alibi::plugins::{
    StripePlan, StripePlugin, StripeSubscription, StripeSubscriptionLookup,
    StripeSubscriptionStore, StripeSubscriptions,
};
use alibi::store::{SchemaMigrator, TransactionStore as _, UserStore as _};

backend_tests!(
    stripe_subscription_rows_support_checkout_and_active_lookup,
    stripe_signup_links_customer_before_the_application_callback,
    stripe_organization_hooks_sync_seats_and_guard_deletion,
    stripe_migration_uses_the_mapped_user_customer_column,
);
postgres_tests!(
    stripe_postgres_seats_match_the_published_kysely_adapter,
    stripe_subscription_rows_support_checkout_and_active_lookup,
    stripe_signup_links_customer_before_the_application_callback,
    stripe_organization_hooks_sync_seats_and_guard_deletion,
    stripe_migration_uses_the_mapped_user_customer_column,
);

async fn stripe_migration_uses_the_mapped_user_customer_column<B: Backend>(db: Db) -> TestResult {
    let (connection, _original) = db.migrated::<B>(SECRET).await?;
    let mut config = AuthConfig::new(SECRET);
    _ = config.user.additional_fields.insert(
        "stripeCustomerId".into(),
        alibi::field_policy::FieldConfig::new(json!({"type":"string"}))
            .field_name("billing_customer")
            .read_only(),
    );
    let store = B::store(Arc::new(config), &connection);
    store.migrate_stripe(false).await?;
    store.migrate_stripe(false).await?;
    let account = store
        .create_user(alibi::CreateUser::new().with_email("mapped-customer@example.test"))
        .await?;
    let stripe = store.stripe_subscriptions().unwrap();
    stripe
        .link_stripe_customer(account.id().as_ref(), false, "cus_mapped")
        .await?;
    assert_eq!(
        stripe
            .stripe_customer_id(account.id().as_ref(), false)
            .await?
            .as_deref(),
        Some("cus_mapped")
    );
    assert_eq!(
        db.text(r#"SELECT billing_customer FROM "user""#, &[])
            .await?
            .as_deref(),
        Some("cus_mapped")
    );
    assert!(
        db.text(r#"SELECT "user"."stripeCustomerId" FROM "user""#, &[])
            .await
            .is_err()
    );
    B::close(connection).await
}

#[tokio::test]
async fn stripe_migration_uses_the_mapped_user_table_on_both_sqlite_adapters() -> TestResult {
    use crate::storage::postgres_user_jsonb_values::{SeaOrmSchema, SqlxSchema};

    fn settings() -> AuthConfig {
        let mut config = AuthConfig::new(SECRET);
        _ = config.user.additional_fields.insert(
            "stripeCustomerId".into(),
            alibi::field_policy::FieldConfig::new(json!({"type":"string"}))
                .field_name("billing_customer")
                .read_only(),
        );
        config
    }

    async fn assert_migration(db: &Db, store: &impl SchemaMigrator) -> TestResult {
        _ = db
            .execute(
                r#"CREATE TABLE "applicationUser" (id text primary key)"#,
                &[],
            )
            .await?;
        _ = db
            .execute(r#"CREATE TABLE "user" (id text primary key)"#, &[])
            .await?;
        store.migrate_stripe_customer_columns(false).await?;
        store.migrate_stripe_customer_columns(false).await?;
        assert_eq!(
            db.text(r#"SELECT name FROM pragma_table_info('applicationUser') WHERE name = 'billing_customer'"#, &[]).await?.as_deref(),
            Some("billing_customer")
        );
        assert_eq!(
            db.text(
                r#"SELECT name FROM pragma_table_info('user') WHERE name = 'billing_customer'"#,
                &[]
            )
            .await?,
            None
        );
        assert_eq!(
            db.text(
                r#"SELECT name FROM sqlite_schema WHERE name = 'subscription'"#,
                &[]
            )
            .await?,
            None
        );
        store.migrate_stripe(false).await?;
        assert_eq!(
            db.text(
                r#"SELECT name FROM sqlite_schema WHERE name = 'subscription'"#,
                &[]
            )
            .await?
            .as_deref(),
            Some("subscription")
        );
        Ok(())
    }

    let db = Db::sqlite().await?;
    let sqlx = crate::storage::Sqlx::connect(&db.url, None).await?;
    assert_migration(
        &db,
        &alibi::sqlx::SqlxStore::<SqlxSchema>::new(settings(), sqlx.clone()),
    )
    .await?;
    crate::storage::Sqlx::close(sqlx).await?;

    let db = Db::sqlite().await?;
    let seaorm = crate::storage::SeaOrm::connect(&db.url, None).await?;
    assert_migration(
        &db,
        &alibi::seaorm::SeaOrmStore::<SeaOrmSchema>::new(settings(), seaorm.clone()),
    )
    .await?;
    crate::storage::SeaOrm::close(seaorm).await
}

async fn stripe_subscription_rows_support_checkout_and_active_lookup<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    store.migrate_stripe(false).await?;
    store.migrate_stripe(true).await?;
    let subscriptions = store.stripe_subscriptions().unwrap();

    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(StripePlugin::new("whsec_test").subscriptions(
            StripeSubscriptions::using_auth_store(vec![StripePlan {
                name: "standard".into(),
                price_id: Some("price_monthly".into()),
                ..Default::default()
            }]),
        ))
        .build()
        .await?;
    let owner = signup(&auth, "stripe-storage-owner@example.test").await;
    let owner_body = body(&owner);
    let reference = owner_body["user"]["id"].as_str().unwrap();
    let row = subscriptions
        .create_subscription(None, reference, "standard", "cus_fixture", json!(3))
        .await?;
    assert_eq!(row.id.len(), 32);
    assert!(row.id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_eq!(row.status, "incomplete");
    assert_eq!(row.fields["cancelAtPeriodEnd"], false);
    assert_eq!(
        subscriptions
            .find_incomplete_subscription(reference)
            .await?
            .unwrap()
            .id,
        row.id
    );
    assert!(!subscriptions.has_trialed(reference).await?);

    let patch = json!({
        "status": "active", "stripeSubscriptionId": "sub_fixture",
        "trialStart": "2026-01-02T03:04:05.000Z", "stripeScheduleId": "sched_fixture",
    });
    let active = subscriptions
        .update_subscription_returning(&row.id, patch.as_object().unwrap().clone())
        .await?
        .unwrap();
    assert_eq!(active.status, "active");
    assert_eq!(active.fields["stripeScheduleId"], "sched_fixture");
    assert_concurrent_subscription_postimages(subscriptions, &row.id).await?;
    assert!(subscriptions.has_trialed(reference).await?);
    assert!(!subscriptions.has_trialed("another").await?);
    assert!(
        subscriptions
            .find_incomplete_subscription(reference)
            .await?
            .is_none()
    );
    let stored = subscriptions
        .find_subscription(StripeSubscriptionLookup::StripeId("sub_fixture"))
        .await?
        .unwrap();
    assert_eq!(stored.fields["trialStart"], "2026-01-02T03:04:05.000Z");
    assert_eq!(stored.fields["stripeScheduleId"], Value::Null);

    let list = Box::pin(auth.dispatch_endpoint(
        StripePlugin::list_active_subscriptions_endpoint(&json!({}))?,
        alibi::endpoint::EndpointOptions {
            headers: Some([("cookie".into(), cookies(&owner))].into_iter().collect()),
            ..Default::default()
        },
    ))
    .await?
    .into_response()?;
    assert_eq!(list.status, 200);
    let list = body(&list);
    assert_eq!(list[0]["priceId"], "price_monthly");
    assert_eq!(list[0]["id"], row.id);
    subscriptions.delete_subscription(&row.id).await?;
    assert!(
        subscriptions
            .update_subscription_returning(&row.id, patch.as_object().unwrap().clone())
            .await?
            .is_none()
    );
    assert!(
        subscriptions
            .list_active_subscriptions(reference, 1)
            .await?
            .is_empty()
    );
    B::close(connection).await
}

async fn stripe_postgres_seats_match_the_published_kysely_adapter<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    store.migrate_stripe(false).await?;
    let subscriptions = store.stripe_subscriptions().unwrap();
    let reference = tokio::process::Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/compat/fixtures/postgres-stripe-seat-values.mjs"
        ))
        .env("STRIPE_FIXTURE_POSTGRES_URL", &db.url)
        .output()
        .await?;
    assert!(
        reference.status.success(),
        "{}",
        String::from_utf8_lossy(&reference.stderr)
    );
    let reference: Value = serde_json::from_slice(&reference.stdout)?;
    assert_eq!(reference["betterAuth"], "1.7.29");
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1_031);

    for (index, case) in cases.iter().enumerate() {
        let make_row = |id: String, seats: Value| StripeSubscription {
            id,
            reference_id: "owner".into(),
            plan: "standard".into(),
            status: "active".into(),
            fields: [("seats".into(), seats)].into(),
        };
        let observed = |result: alibi::AuthResult<StripeSubscription>| -> TestResult<Value> {
            match result {
                Ok(row) => {
                    let seats = row.fields["seats"].as_f64().map(|seats| {
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "PostgreSQL returned an integer column"
                        )]
                        let integer = seats as i32;
                        integer
                    });
                    Ok(json!({"seats": seats, "status": row.status}))
                }
                Err(error) if matches!(&error, AuthError::Database(_)) => {
                    Ok(json!({"error": true}))
                }
                Err(error) => Err(error.into()),
            }
        };
        let inserted = subscriptions
            .insert_subscription(make_row(
                format!("rust-insert-{index}"),
                case["seats"].clone(),
            ))
            .await;
        assert_eq!(
            observed(inserted)?,
            case["inserted"],
            "insert seats {}",
            case["seats"]
        );

        let existing = subscriptions
            .insert_subscription(make_row(format!("rust-update-{index}"), json!(17)))
            .await?;
        let patch = json!({"seats": case["seats"], "status": "trialing"});
        let updated = subscriptions
            .update_subscription_returning(&existing.id, patch.as_object().unwrap().clone())
            .await
            .map(Option::unwrap);
        assert_eq!(
            observed(updated)?,
            case["updated"],
            "update seats {}",
            case["seats"]
        );
        let saved = subscriptions
            .find_subscription(StripeSubscriptionLookup::LocalId(&existing.id))
            .await?
            .unwrap();
        assert_eq!(
            observed(Ok(saved))?,
            case["saved"],
            "persisted seats {}",
            case["seats"]
        );
    }
    B::close(connection).await
}

async fn assert_concurrent_subscription_postimages(
    subscriptions: &dyn StripeSubscriptionStore,
    id: &str,
) -> TestResult {
    let first = json!({"stripeScheduleId": null, "seats": 3});
    let second = json!({"seats": 6});
    let (first, second) = tokio::try_join!(
        subscriptions.update_subscription_returning(id, first.as_object().unwrap().clone()),
        subscriptions.update_subscription_returning(id, second.as_object().unwrap().clone()),
    )?;
    assert_eq!(first.unwrap().fields["seats"], 3.0);
    assert_eq!(second.unwrap().fields["seats"], 6.0);
    Ok(())
}

#[cfg(feature = "seaorm-mysql")]
#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL pointing to a disposable database"]
async fn mysql_stripe_subscription_updates_return_their_own_postimages() -> TestResult {
    use crate::storage::SeaOrm;
    use alibi::seaorm::sea_orm::ConnectionTrait as _;

    let mut url = url::Url::parse(&std::env::var("BETTER_AUTH_TEST_MYSQL_URL")?)?;
    let admin = SeaOrm::connect(url.as_str(), None).await?;
    let database = format!("alibi_stripe_{}", uuid::Uuid::new_v4().simple());
    _ = admin
        .execute_unprepared(&format!(
            "CREATE DATABASE `{database}` CHARACTER SET utf8mb4"
        ))
        .await?;
    url.set_path(&format!("/{database}"));
    let result: TestResult = async {
        let connection = SeaOrm::connect(url.as_str(), None).await?;
        _ = connection
            .execute_unprepared("CREATE TABLE `user` (id VARCHAR(255) PRIMARY KEY)")
            .await?;
        let store = SeaOrm::store(Arc::new(AuthConfig::new(SECRET)), &connection);
        store.migrate_stripe(false).await?;
        let subscriptions = store.stripe_subscriptions().unwrap();
        let row = subscriptions
            .create_subscription(None, "owner", "standard", "cus_fixture", json!(1))
            .await?;
        assert_concurrent_subscription_postimages(subscriptions, &row.id).await?;
        SeaOrm::close(connection).await
    }
    .await;
    _ = admin
        .execute_unprepared(&format!("DROP DATABASE `{database}`"))
        .await?;
    result
}

#[derive(Clone, Default)]
struct CustomerFixture(Arc<Mutex<Vec<serde_json::Value>>>);

#[async_trait::async_trait]
impl alibi::plugins::StripeApi for CustomerFixture {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, alibi::plugins::StripeApiError> {
        let parameter = |key| {
            parameters
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        let value = match (&method, path) {
            (HttpMethod::Get, ["customers", "search"]) => json!({
                "data": [{
                    "id": "cus_other_owner",
                    "metadata": { "userId": "somebody-else", "customerType": "user" },
                }],
            }),
            (HttpMethod::Post, ["customers"])
                if parameter("email") == Some("stripe-signup@example.test")
                    && parameter("description") == Some("Application-created customer")
                    && parameter("metadata[userId]").is_some_and(|owner| owner != "spoof")
                    && parameter("metadata[customerType]") == Some("user") =>
            {
                json!({ "id": "cus_signup", "email": "stripe-signup@example.test" })
            }
            (HttpMethod::Get, ["customers", "cus_signup"]) => {
                json!({ "id": "cus_signup", "email": "stripe-signup@example.test" })
            }
            _ => {
                return Err(alibi::plugins::StripeApiError {
                    code: Some("resource_missing".into()),
                    message: format!("Unexpected customer fixture request {path:?}"),
                });
            }
        };
        self.0
            .lock()
            .unwrap()
            .push(json!({ "path": path, "method": format!("{method:?}") }));
        Ok(value)
    }
}

#[async_trait::async_trait]
impl alibi::plugins::StripeUserCustomerHooks for CustomerFixture {
    async fn create_parameters(
        &self,
        _user: &alibi::UserView,
        _call: &alibi::endpoint::EndpointCall,
    ) -> alibi::AuthResult<serde_json::Map<String, Value>> {
        Ok(serde_json::Map::from_iter([
            ("description".into(), json!("Application-created customer")),
            (
                "metadata".into(),
                json!({"userId": "spoof", "customerType": "organization"}),
            ),
            ("email".into(), json!("overridden@example.test")),
        ]))
    }

    async fn customer_ready(
        &self,
        customer: &Value,
        user: &alibi::UserView,
        _call: &alibi::endpoint::EndpointCall,
    ) -> alibi::AuthResult<()> {
        let retained = user
            .extension_fields
            .get("stripeCustomerId")
            .and_then(alibi::utils::json::JsValue::as_str);
        assert_eq!(retained, customer["id"].as_str());
        self.0
            .lock()
            .unwrap()
            .push(json!({"ready": user.id, "customer": retained}));
        Ok(())
    }
}

async fn stripe_signup_links_customer_before_the_application_callback<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    store.migrate_stripe(false).await?;
    let fixture = CustomerFixture::default();
    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(
            StripePlugin::new("whsec_test")
                .api(fixture.clone())
                .create_customer_on_signup(true)
                .user_customer_hooks(fixture.clone()),
        )
        .build()
        .await?;
    let owner = signup(&auth, "stripe-signup@example.test").await;
    let owner_body = body(&owner);
    let user = owner_body["user"]["id"].as_str().unwrap();
    let subscriptions = store.stripe_subscriptions().unwrap();
    assert_eq!(
        subscriptions
            .stripe_customer_id(user, false)
            .await?
            .as_deref(),
        Some("cus_signup"),
    );
    assert_eq!(
        subscriptions
            .stripe_customer_references("cus_signup", false, 2)
            .await?[0]
            .reference_id,
        user,
    );
    assert_eq!(
        *fixture.0.lock().unwrap(),
        vec![
            json!({"path": ["customers", "search"], "method": "Get"}),
            json!({"path": ["customers"], "method": "Post"}),
            json!({"path": ["customers", "cus_signup"], "method": "Get"}),
            json!({"ready": user, "customer": "cus_signup"}),
        ]
    );
    B::close(connection).await
}

#[derive(Clone, Default)]
struct OrganizationBillingFixture(Arc<Mutex<Vec<&'static str>>>);

#[async_trait::async_trait]
impl alibi::plugins::StripeApi for OrganizationBillingFixture {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, alibi::plugins::StripeApiError> {
        let parameter = |key| {
            parameters
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        let (event, value) = match (method, path) {
            (HttpMethod::Get, ["customers", "cus_org"]) => (
                "read-name",
                json!({"id": "cus_org", "name": "Billing organization"}),
            ),
            (HttpMethod::Post, ["customers", "cus_org"])
                if parameter("name") == Some("Renamed") =>
            {
                ("rename", json!({}))
            }
            (HttpMethod::Get, ["subscriptions", "sub_org"]) => (
                "read-seats",
                json!({"id": "sub_org", "status": "active", "items": {
                    "data": [{"id": "si_org_seats", "price": {"id": "price_seat"}, "quantity": 1}]
                }}),
            ),
            (HttpMethod::Post, ["subscriptions", "sub_org"])
                if parameter("items[0][id]") == Some("si_org_seats")
                    && parameter("items[0][quantity]") == Some("2")
                    && parameter("proration_behavior") == Some("always_invoice") =>
            {
                ("seats", json!({}))
            }
            (HttpMethod::Get, ["subscriptions"])
                if parameter("customer") == Some("cus_org")
                    && parameter("status") == Some("all")
                    && parameter("limit") == Some("100") =>
            {
                if parameter("starting_after") == Some("sub_canceled") {
                    (
                        "active-page",
                        json!({"data": [{"id": "sub_org", "status": "active"}], "has_more": false}),
                    )
                } else {
                    (
                        "canceled-page",
                        json!({"data": [{"id": "sub_canceled", "status": "canceled"}], "has_more": true}),
                    )
                }
            }
            _ => {
                return Err(alibi::plugins::StripeApiError {
                    code: Some("resource_missing".into()),
                    message: format!("Unexpected organization billing request {path:?}"),
                });
            }
        };
        self.0.lock().unwrap().push(event);
        Ok(value)
    }
}

async fn stripe_organization_hooks_sync_seats_and_guard_deletion<B: Backend>(db: Db) -> TestResult {
    use alibi::plugins::OrganizationPlugin;
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    store.migrate_stripe(true).await?;
    let fixture = OrganizationBillingFixture::default();
    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(OrganizationPlugin::new())
        .plugin(
            StripePlugin::new("whsec_test")
                .api(fixture.clone())
                .subscriptions(
                    StripeSubscriptions::using_auth_store(vec![StripePlan {
                        name: "standard".into(),
                        price_id: Some("price_monthly".into()),
                        seat_price_id: Some("price_seat".into()),
                        proration_behavior: Some("always_invoice".into()),
                        ..Default::default()
                    }])
                    .organizations(true),
                ),
        )
        .build()
        .await?;
    let owner = signup(&auth, "organization-billing-owner@example.test").await;
    let target = signup(&auth, "organization-billing-target@example.test").await;
    let cookie = cookies(&owner);
    let target_body = body(&target);
    let target_id = target_body["user"]["id"].as_str().unwrap();
    let created = call(
        &auth,
        request(
            "/organization/create",
            Some(json!({
                "name": "Billing organization", "slug": "billing-organization",
            })),
            &cookie,
        ),
        200,
    )
    .await;
    let organization = body(&created);
    let organization_id = organization["id"].as_str().unwrap();
    let subscriptions = store.stripe_subscriptions().unwrap();
    subscriptions
        .link_stripe_customer(organization_id, true, "cus_org")
        .await?;
    let local = subscriptions
        .create_subscription(None, organization_id, "standard", "cus_org", json!(1))
        .await?;
    subscriptions
        .update_subscription(
            &local.id,
            serde_json::Map::from_iter([
                ("status".into(), json!("active")),
                ("stripeSubscriptionId".into(), json!("sub_org")),
            ]),
        )
        .await?;
    let _ = call(
        &auth,
        request(
            "/organization/update",
            Some(json!({
                "organizationId": organization_id, "data": {"name": "Renamed"},
            })),
            &cookie,
        ),
        200,
    )
    .await;

    let _ = Box::pin(auth.dispatch_endpoint(
        OrganizationPlugin::add_member_endpoint(&serde_json::from_value(json!({
            "userId": target_id, "organizationId": organization_id, "role": "member",
        }))?)?,
        alibi::endpoint::EndpointOptions::default(),
    ))
    .await?;
    let seats = subscriptions
        .find_subscription(StripeSubscriptionLookup::LocalId(&local.id))
        .await?
        .and_then(|row| row.fields.get("seats").and_then(Value::as_f64));
    assert_eq!(seats, Some(2.0));
    let denied = call(
        &auth,
        request(
            "/organization/delete",
            Some(json!({
                "organizationId": organization_id,
            })),
            &cookie,
        ),
        400,
    )
    .await;
    assert_eq!(
        body(&denied)["code"],
        "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION"
    );
    assert!(
        auth.context()
            .database
            .get_organization_by_id(organization_id)
            .await?
            .is_some()
    );
    assert_eq!(
        *fixture.0.lock().unwrap(),
        [
            "read-name",
            "rename",
            "read-seats",
            "seats",
            "canceled-page",
            "active-page"
        ]
    );
    B::close(connection).await
}
