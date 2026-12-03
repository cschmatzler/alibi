#![cfg(feature = "mssql")]

use alibi::mssql::{
    AuthMethod, Config, MssqlComparison, MssqlConnection, MssqlDatabase, MssqlExpectedTable,
    MssqlFilter, MssqlRelation, MssqlSchema, MssqlStore,
};
use alibi::plugins::EmailPasswordPlugin;
use alibi::session::SessionPublication;
use alibi::store::oauth_clients::{
    OAuthClientRegistrationReplacement, PersistOAuthClientRegistration,
};
use alibi::store::schema_validation::ExpectedTable;
use alibi::store::scim::{
    CreateScimManagedConnection, DecommissionScimManagedConnection, RevokeScimManagedCredential,
    RotateScimManagedCredential, ScimManagedConnectionEventQuery, ScimManagedStore,
};
use alibi::store::{
    AccountStore, ApiKeyStore, BoxedTransactionValue, ConsumeApiKeyResult, CreateOAuthClient,
    CreateOAuthResource, CreateOAuthToken, DeviceCodeStore, InvitationStore, JwkStore,
    MemberPageQuery, MemberStore, OAuthClientStore, OAuthTokenKind, OrganizationRoleStore,
    OrganizationStore, PasskeyStore, SessionStore, SsoProvider, SsoProviderStore,
    SsoProviderUpdate, StripeSubscriptionLookup, StripeSubscriptionStore, TeamStore,
    TransactionStore, TwoFactorStore, UserStore, VerificationStore, WalletAddressStore,
};
use alibi::types::{
    AddTeamMemberResult, CreateDeviceCode, CreateOrganizationRole, CreatePasskey, CreateTwoFactor,
    CreateWalletAddress, OrganizationRoleSelector, UpdateDeviceCode, UpdatePasskeyAuthentication,
};
use alibi::utils::json::JsValue;
use alibi::verification::{VerificationCreation, VerificationPublication};
use alibi::{
    Alibi, AuthAccount, AuthConfig, AuthError, AuthRequest, AuthResult, CreateAccount,
    CreateApiKey, CreateInvitation, CreateJwk, CreateMember, CreateOrganization, CreateSession,
    CreateTeam, CreateUser, CreateVerification, DatabaseError, HttpMethod, InvitationStatus,
    ListUsersParams, UpdateAccount, UpdateApiKey, UpdateOrganization, UpdateUser,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "mssql_adapter/mapped_api_key.rs"]
mod mapped_api_key;
#[path = "mssql_adapter/mapped_verification.rs"]
mod mapped_verification;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConfig {
    host: String,
    port: Option<u16>,
    database: String,
    username: String,
    password: String,
    trust_server_certificate: Option<bool>,
}

fn database() -> Result<MssqlDatabase, Box<dyn std::error::Error>> {
    let settings: TestConfig = serde_json::from_str(&std::env::var("ALIBI_MSSQL_TEST_CONFIG")?)?;
    let mut config = Config::new();
    config.host(settings.host);
    config.port(settings.port.unwrap_or(1433));
    config.database(settings.database);
    config.authentication(AuthMethod::sql_server(settings.username, settings.password));
    if settings.trust_server_certificate.unwrap_or(false) {
        config.trust_cert();
    }
    Ok(MssqlDatabase::new(config))
}

async fn execute(connection: &mut MssqlConnection, sql: &str) -> AuthResult<()> {
    let query_error = |error: tiberius::error::Error| DatabaseError::Query(error.to_string());
    _ = connection
        .simple_query(sql)
        .await
        .map_err(query_error)?
        .into_results()
        .await
        .map_err(query_error)?;
    Ok(())
}

async fn reference(mode: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let output = tokio::process::Command::new("node")
        .arg("observe.mjs")
        .arg(mode)
        .current_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/compat/fixtures/mssql-host"
        ))
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "SQL Server reference failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[tokio::test]
#[ignore = "requires a disposable SQL Server database and the pinned mssql-host dependencies"]
async fn sql_server_catalog_matches_kysely_and_transactions_commit_or_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    let database = database()?;
    let schema = format!(
        "alibi_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
    );
    let mut setup = database.connect().await?;
    execute(&mut setup, &format!("CREATE SCHEMA [{schema}]")).await?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        execute(&mut setup, &format!(r#"
            CREATE TABLE [{schema}].[users] (
                [id] int IDENTITY PRIMARY KEY,
                [label] varchar(255) NULL,
                [alias] AS UPPER([label]),
                [marker] uniqueidentifier ROWGUIDCOL NOT NULL DEFAULT NEWID(),
                [required] int NOT NULL
            );
            CREATE TABLE [{schema}].[kysely_migration] ([name] varchar(100) NOT NULL);
            CREATE TABLE [dbo].[{schema}] ([id] int NOT NULL PRIMARY KEY);
            CREATE UNIQUE INDEX [filtered_labels] ON [{schema}].[users] ([label])
                INCLUDE ([required]) WHERE [label] IS NOT NULL;
            CREATE INDEX [disabled_required] ON [{schema}].[users] ([required]);
            ALTER INDEX [disabled_required] ON [{schema}].[users] DISABLE;
        "#)).await?;
        execute(&mut setup, &format!(
            "CREATE VIEW [{schema}].[users_view] AS SELECT [id], [label] FROM [{schema}].[users]"
        )).await?;
        let expected = [
            MssqlExpectedTable {
                table: ExpectedTable { name: "users".into(), columns: vec!["id".into(), "label".into(), "missing".into()] },
                schema: Some(schema.clone()),
            },
            MssqlExpectedTable {
                table: ExpectedTable { name: schema.clone(), columns: vec!["id".into()] },
                schema: None,
            },
            MssqlExpectedTable {
                table: ExpectedTable { name: "nonexistent".into(), columns: vec!["id".into()] },
                schema: Some(schema.clone()),
            },
        ];
        let observed = json!({
            "defaultSchema": database.default_schema().await?,
            "tables": database.tables(false).await?.into_iter()
                .filter(|table| table.schema.as_deref() == Some(schema.as_str())).collect::<Vec<_>>(),
            "findings": database.schema_findings(&expected).await?,
        });
        assert_eq!(observed, reference(&schema).await?);
        assert!(database.tables(true).await?.iter().any(|table| {
            table.schema.as_deref() == Some(schema.as_str()) && table.name == "kysely_migration"
        }));
        let indexes = database.indexes(&schema).await?;
        let filtered = indexes.iter().find(|index| index.name == "filtered_labels").ok_or("missing filtered index")?;
        assert!(filtered.unique && filtered.partial && filtered.valid);
        let [column] = filtered.columns.as_slice() else { return Err("included column appeared in index keys".into()) };
        assert_eq!((column.name.as_str(), column.position, column.full_length), ("label", 1, true));
        assert!(indexes.iter().any(|index| index.name == "disabled_required" && !index.valid));

        let users = MssqlRelation { schema: Some(&schema), table: "users", id: "id" };
        let kept = String::from("kept");
        database.transaction(async |connection| {
            users.insert(connection, &[("label", &kept), ("required", &1_i32)]).await.map(|_| ())
        }).await?;
        let failure = database.transaction(async |connection| {
            execute(connection, &format!("INSERT INTO [{schema}].[users] ([label], [required]) VALUES ('removed', 2)")).await?;
            Err::<(), _>(AuthError::internal("rollback fixture"))
        }).await.unwrap_err();
        assert!(failure.to_string().contains("rollback fixture"));
        let rows = users.find_many(&mut setup, &["label"], MssqlFilter::default(), None, Some(0), Some(0)).await?;
        let [row] = rows.as_slice() else { return Err("rollback did not restore the transaction snapshot".into()) };
        assert_eq!(row.try_get::<&str, _>("label")?, Some("kept"));
        let conditions = [("label", MssqlComparison::Equal(&kept))];
        let filter = MssqlFilter { all: &conditions, any: &[] };
        let updated = users.increment_one(&mut setup, filter, &[], &[("required", &2_i32)]).await?
            .ok_or("missing guarded increment postimage")?;
        assert_eq!(updated.try_get::<i32, _>("required")?, Some(3));
        let mut contender = database.connect().await?;
        let (first, second) = tokio::join!(
            users.consume_one(&mut setup, filter), users.consume_one(&mut contender, filter),
        );
        let consumed: Vec<_> = [first?, second?].into_iter().flatten().collect();
        let [row] = consumed.as_slice() else { return Err("single-row consume returned more than one preimage".into()) };
        assert_eq!(row.try_get::<i32, _>("required")?, Some(3));
        Ok(())
    }.await;
    let cleanup = execute(
        &mut setup,
        &format!(
            r#"
        DROP VIEW IF EXISTS [{schema}].[users_view];
        DROP TABLE IF EXISTS [{schema}].[users], [{schema}].[kysely_migration], [dbo].[{schema}];
        DROP SCHEMA [{schema}];
    "#
        ),
    )
    .await;
    result?;
    cleanup?;
    Ok(())
}

#[test]
#[ignore = "requires a disposable SQL Server schema without existing auth tables"]
fn sql_server_core_schema_and_verification_generations() -> Result<(), Box<dyn std::error::Error>> {
    // The full adapter fixture executes several large debug-build futures.
    let fixture = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime
                .block_on(exercise_sql_server_core_and_plugins())
                .map_err(|error| error.to_string())
        })?;
    match fixture.join() {
        Ok(result) => Ok(result?),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn exercise_sql_server_core_and_plugins() -> Result<(), Box<dyn std::error::Error>> {
    let database = database()?;
    let schema = database.default_schema().await?;
    let core_tables = [
        "scimManagedConnectionEvent",
        "scimManagedCredential",
        "scimManagedConnection",
        "scimConnectionBinding",
        "scimGroupMember",
        "scimGroup",
        "scimProjectionGrant",
        "scimUser",
        "scimSubject",
        "scimIdentityTombstone",
        "oauthClientResource",
        "oauthResource",
        "oauthAccessToken",
        "oauthRefreshToken",
        "oauthConsent",
        "oauthClientAssertion",
        "oauthClient",
        "apikey",
        "ssoMappedFixture",
        "ssoMigratedFixture",
        "ssoProvider",
        "subscription",
        "teamMember",
        "team",
        "organizationRole",
        "invitation",
        "member",
        "organization",
        "deviceCode",
        "passkey",
        "twoFactorMappedFixture",
        "twoFactor",
        "walletAddress",
        "jwks",
        "verificationMappedFixture",
        "verification",
        "account",
        "session",
        "user",
    ];
    if database.tables(false).await?.iter().any(|table| {
        table.schema.as_deref() == Some(schema.as_str())
            && core_tables.contains(&table.name.as_str())
    }) {
        return Err("The SQL Server verification fixture requires an empty core schema".into());
    }
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let mut config = AuthConfig::new("local-sql-server-parity-secret-for-verification");
        config.advanced.database.generate_id = Some(alibi::config::DatabaseIdStrategy::Uuid);
        let store = MssqlStore::new(config, database.clone());
        assert!(matches!(
            store.check_schema().await,
            Err(AuthError::SchemaMismatch(_))
        ));
        let configured = MssqlStore::new(core_field_fixture(false), database.clone());
        let (first, second) = tokio::join!(configured.migrate_core(), configured.migrate_core());
        first?;
        second?;
        configured.check_schema().await?;
        let fresh_fields = core_fixture_layout(&database).await?;
        store.check_schema().await?;
        store.migrate_jwt().await?;
        store.migrate_passkey().await?;
        let mut connection = database.connect().await?;
        let quoted_schema = schema.replace(']', "]]");
        execute(
            &mut connection,
            &format!(
                "CREATE TABLE [{quoted_schema}].[twoFactor] (
                [id] varchar(36) NOT NULL PRIMARY KEY, [secret] varchar(8000) NOT NULL,
                [backupCodes] varchar(8000) NOT NULL, [userId] varchar(36) NOT NULL
                    REFERENCES [{quoted_schema}].[user]([id]) ON DELETE CASCADE
            )",
            ),
        )
        .await?;
        store.migrate_two_factor().await?;
        store.migrate_device_authorization().await?;
        store.migrate_siwe().await?;
        let mut mapped = AuthConfig::new("local-sql-server-mapped-stripe-customer");
        _ = mapped.user.additional_fields.insert(
            "stripeCustomerId".into(),
            alibi::field_policy::FieldConfig::new(json!({"type":"string"}))
                .field_name("billing customer"),
        );
        let mapped = MssqlStore::new(mapped, database.clone());
        mapped.migrate_stripe_customer_columns(false).await?;
        mapped.migrate_stripe_customer_columns(false).await?;
        let tables = database.tables(false).await?;
        assert!(
            !tables
                .iter()
                .any(|table| table.name == "subscription"
                    && table.schema.as_deref() == Some(&schema))
        );
        let columns = &tables
            .iter()
            .find(|table| table.name == "user" && table.schema.as_deref() == Some(&schema))
            .ok_or("Missing Stripe customer table")?
            .columns;
        assert!(
            columns
                .iter()
                .any(|column| column.name == "billing customer")
        );
        assert!(
            !columns
                .iter()
                .any(|column| column.name == "stripeCustomerId")
        );
        store.migrate_stripe(false).await?;
        store.migrate_api_key().await?;
        exercise_typed_transaction(&store).await?;
        let created = chrono::Utc::now() - chrono::Duration::minutes(1);
        let expiry = created + chrono::Duration::hours(1);
        let publication = VerificationPublication {
            store_in_database: true,
            secondary_storage: None,
            cache_key: "generation".into(),
        };
        for (value, offset) in [("older", 0), ("latest", 1)] {
            let timestamp = created + chrono::Duration::seconds(offset);
            store
                .create_verification_record(
                    VerificationCreation {
                        additional_fields: Default::default(),
                        id: None,
                        identifier: "generation".into(),
                        value: value.into(),
                        expires_at: expiry,
                        created_at: timestamp,
                        updated_at: timestamp,
                    },
                    publication.clone(),
                )
                .await?;
        }
        assert!(
            store
                .consume_verification("generation", "older")
                .await?
                .is_none()
        );
        let (left, right) = tokio::join!(
            store.consume_verification_by_identifier("generation"),
            store.consume_verification_by_identifier("generation"),
        );
        let winners: Vec<_> = [left?, right?].into_iter().flatten().collect();
        let [winner] = winners.as_slice() else {
            return Err("expected one winning generation".into());
        };
        assert_eq!(winner.value, "latest");
        let has_older_generation = store
            .get_latest_verification_by_identifier("generation")
            .await?
            .is_some();
        assert!(!has_older_generation);
        let reservation = CreateVerification {
            identifier: "reserved".into(),
            value: "reservation-value".into(),
            expires_at: expiry,
        };
        let (left, right) = tokio::join!(
            store.reserve_verification(reservation.clone()),
            store.reserve_verification(reservation.clone()),
        );
        let reservations = [left?, right?];
        let [first, second] = reservations;
        assert_ne!(first, second);
        let (owner, user) = exercise_users(&store).await?;
        assert_eq!(
            Box::pin(exercise_configured_core(&database, &owner, fresh_fields)).await?,
            reference("core-fields").await?,
        );
        exercise_plugin_records(&store, &owner, expiry).await?;
        exercise_mapped_two_factor(&store, &owner).await?;
        assert_eq!(
            Box::pin(exercise_organization_records(&store, &owner, expiry)).await?,
            reference("organization").await?,
        );
        assert_eq!(
            Box::pin(exercise_organization_joins(&store)).await?,
            reference("organization-joins").await?,
        );
        assert_eq!(
            JsValue::from(exercise_api_key_records(&store, &owner).await?),
            JsValue::from(reference("api-key").await?),
        );
        Box::pin(mapped_api_key::exercise(&database, false)).await?;
        assert_eq!(
            Box::pin(exercise_mapped_sso(&store, &database, &owner)).await?,
            reference("sso-migration").await?,
        );
        exercise_sso_records(&store, &owner).await?;
        exercise_oauth_upgrade(&store).await?;
        assert_eq!(
            exercise_oauth_references(&store).await?,
            reference("oauth-references").await?,
        );
        assert_eq!(
            Box::pin(exercise_oauth_provider(&store, expiry)).await?,
            reference("oauth-provider").await?
        );
        assert_eq!(
            Box::pin(exercise_http_store(&database)).await?,
            reference("http").await?
        );
        assert_eq!(
            Box::pin(exercise_managed_scim(&store)).await?,
            reference("managed-scim").await?
        );
        assert_eq!(
            Box::pin(exercise_scim_protocol(&database)).await?,
            reference("scim-protocol").await?
        );
        let observed = json!({
            "winners": [winner.value],
            "hasOlderGeneration": has_older_generation,
            "reservationWinners": reservations.into_iter().filter(|won| *won).count(),
            "user": user,
            "keyring": exercise_jwks(&store, expiry).await?,
            "account": exercise_accounts(&store, &owner, expiry).await?,
            "session": exercise_sessions(&store, &owner, expiry).await?,
        });
        assert_eq!(observed, reference("verification").await?);
        assert_eq!(
            Box::pin(mapped_verification::exercise_upgrade(&store)).await?,
            reference("mapped-verification").await?,
        );
        Ok(())
    }
    .await;
    let mut connection = database.connect().await?;
    let schema = schema.replace(']', "]]");
    for table in core_tables {
        execute(
            &mut connection,
            &format!("DROP TABLE IF EXISTS [{schema}].[{table}]"),
        )
        .await?;
    }
    result?;
    let serial = async {
        Box::pin(exercise_serial_plugin_schemas(&database)).await?;
        Box::pin(mapped_api_key::exercise(&database, true)).await
    }
    .await;
    for table in [
        "ssoMappedFixture",
        "twoFactorMappedFixture",
        "oauthClientResource",
        "oauthResource",
        "oauthAccessToken",
        "oauthRefreshToken",
        "oauthConsent",
        "oauthClientAssertion",
        "oauthClient",
        "verificationMappedFixture",
        "verification",
        "account",
        "session",
        "user",
    ] {
        execute(
            &mut connection,
            &format!("DROP TABLE IF EXISTS [{schema}].[{table}]"),
        )
        .await?;
    }
    serial?;
    let secondary = Box::pin(mapped_verification::exercise_secondary_schema(&database)).await;
    for table in ["verification", "account", "session", "user"] {
        execute(
            &mut connection,
            &format!("DROP TABLE IF EXISTS [{schema}].[{table}]"),
        )
        .await?;
    }
    assert_eq!(secondary?, reference("verification-cache-schema").await?);
    Ok(())
}

async fn exercise_scim_protocol(database: &MssqlDatabase) -> AuthResult<Value> {
    use alibi::plugins::ScimPlugin;
    use alibi::plugins::scim::{ScimConnectionOptions, ScimCredential};

    const BASE: &str = "http://fixture.example.test";
    const CONNECTION: &str = "rust-mssql-provisioning";
    const DOMAIN: &str = "mssql-provisioning-domain";
    const TOKEN: &str = "rust-mssql-provisioning-token";
    const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
    const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
    const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

    let config = AuthConfig::new("local-sql-server-parity-secret-for-verification").base_url(BASE);
    let auth = Alibi::<MssqlSchema>::new(config.clone())
        .store(MssqlStore::new(config, database.clone()))
        .plugin(ScimPlugin::new().connections(vec![ScimConnectionOptions {
            id: CONNECTION.into(),
            provisioning_domain_id: Some(DOMAIN.into()),
            credentials: vec![ScimCredential::new("fixture", TOKEN)],
        }]))
        .build()
        .await?;
    let request =
        async |method, path: &str, body: Option<Value>| -> AuthResult<alibi::AuthResponse> {
            let mut headers = HashMap::from([
                ("origin".into(), BASE.into()),
                ("authorization".into(), format!("Bearer {TOKEN}")),
                ("accept".into(), "application/scim+json".into()),
            ]);
            if body.is_some() {
                _ = headers.insert("content-type".into(), "application/scim+json".into());
            }
            let body = body.map(|body| serde_json::to_vec(&body)).transpose()?;
            auth.handle_request(AuthRequest::from_parts(
                method,
                format!("/api/auth/scim/v2/{path}"),
                headers,
                body,
                HashMap::new(),
            ))
            .await
        };
    let decode = |response: &alibi::AuthResponse| -> AuthResult<Value> {
        serde_json::from_slice(&response.body).map_err(Into::into)
    };
    let resource_id = |body: &Value| -> AuthResult<String> {
        body["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| AuthError::internal("SCIM response omitted id"))
    };
    let alice_body = json!({"schemas":[USER], "userName":"rust-scim-alice@example.test", "displayName":"Alice", "externalId":"wire-alice"});
    let alice = request(HttpMethod::Post, "Users", Some(alice_body.clone())).await?;
    let alice_id = resource_id(&decode(&alice)?)?;
    let bob = request(
        HttpMethod::Post,
        "Users",
        Some(json!({
            "schemas":[USER], "userName":"rust-scim-bob@example.test", "displayName":"Bob",
        })),
    )
    .await?;
    let bob_id = resource_id(&decode(&bob)?)?;
    let eve = request(
        HttpMethod::Post,
        "Users",
        Some(json!({
            "schemas":[USER], "userName":"rust-scim-eve@example.test", "displayName":"Eve",
        })),
    )
    .await?;
    let group = request(
        HttpMethod::Post,
        "Groups",
        Some(json!({
            "schemas":[GROUP], "displayName":"Reviewers", "members":[{"value":alice_id}],
        })),
    )
    .await?;
    let group_id = resource_id(&decode(&group)?)?;

    // Check native projection storage on the same connection used for the read and grant changes.
    let projected_source = alice_id.clone();
    let grant_source = group_id.clone();
    auth.store()
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                use alibi::store::CreateScimProjectionGrant;
                let mut projection = tx
                    .prepare_scim_projection(DOMAIN, std::slice::from_ref(&projected_source), true)
                    .await?;
                let source = projection
                    .pop()
                    .and_then(|mut user| user.role_sources.pop())
                    .ok_or_else(|| AuthError::internal("Expected a scoped Group role source"))?;
                let user_id = source.user_id.clone();
                let data = CreateScimProjectionGrant {
                    connection_id: source.connection_id,
                    provisioning_domain_id: source.provisioning_domain_id,
                    scim_user_id: source.scim_user_id,
                    user_id: user_id.clone(),
                    source_id: grant_source,
                    source_value: "Reviewers".into(),
                    role: "reader".into(),
                    grant_key: "rust-mssql-reader-grant".into(),
                    created_at: chrono::Utc::now(),
                };
                tx.create_scim_projection_grant(data).await?;
                let state = tx.reconcile_scim_identity(&user_id).await?;
                assert!(state.active);
                assert_eq!(
                    state.profile_source_id.as_deref(),
                    Some(projected_source.as_str())
                );
                let projection = tx
                    .prepare_scim_projection(DOMAIN, std::slice::from_ref(&projected_source), true)
                    .await?;
                let grant = &projection[0].removed_grant_ids;
                assert_eq!(grant.len(), 1);
                tx.remove_scim_projection_grants("unrelated-domain", &user_id, grant)
                    .await?;
                let observed = tx
                    .prepare_scim_projection(DOMAIN, std::slice::from_ref(&projected_source), true)
                    .await?;
                assert_eq!(observed[0].existing_grants.len(), 1);
                tx.remove_scim_projection_grants(DOMAIN, &user_id, grant)
                    .await?;
                Ok(Box::new(()) as BoxedTransactionValue)
            })
        }))
        .await?;

    let group_path = format!("Groups/{group_id}");
    let failed_group = group_id.clone();
    let failed = auth
        .store()
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                tx.delete_scim_group(&failed_group, CONNECTION, DOMAIN, true)
                    .await?;
                Err(AuthError::internal("Rollback SCIM Group deletion"))
            })
        }))
        .await;
    assert!(
        matches!(failed, Err(AuthError::Internal(message)) if message == "Rollback SCIM Group deletion")
    );
    let before = request(HttpMethod::Get, &group_path, None).await?;
    assert_eq!(
        decode(&before)?["members"].as_array().map(Vec::len),
        Some(1)
    );

    let full = request(HttpMethod::Patch, &group_path, Some(json!({
        "schemas":[PATCH], "Operations":[{"op":"replace","path":"displayName","value":"Readers"},
            {"op":"add","path":"members","value":[{"value":bob_id}]}],
    }))).await?;
    let full_read = request(HttpMethod::Get, &group_path, None).await?;
    let full_state = decode(&full_read)?;
    let remove = request(HttpMethod::Patch, &group_path, Some(json!({
        "schemas":[PATCH], "Operations":[{"op":"remove","path":format!("members[value eq \"{bob_id}\"]")}],
    }))).await?;
    let bob_path = format!("Users/{bob_id}");
    let replaced = request(HttpMethod::Put, &bob_path, Some(json!({
        "schemas":[USER], "userName":"rust-scim-bob@example.test", "displayName":"Bob updated", "active":false,
    }))).await?;
    let replaced_user = decode(&replaced)?;
    let alice_path = format!("Users/{alice_id}");
    let alice_owner = scim_protocol_owner(database, &alice_id).await?;
    let deleted = request(HttpMethod::Delete, &alice_path, None).await?;
    let after_read = request(HttpMethod::Get, &group_path, None).await?;
    let empty = decode(&after_read)?["members"]
        .as_array()
        .is_some_and(Vec::is_empty);
    let recreated = request(HttpMethod::Post, "Users", Some(alice_body)).await?;
    let recreated_id = resource_id(&decode(&recreated)?)?;
    let retained_owner = scim_protocol_owner(database, &recreated_id).await? == alice_owner;
    let group_deleted = request(HttpMethod::Delete, &group_path, None).await?;
    let group_missing = request(HttpMethod::Get, &group_path, None).await?;
    let statuses = [
        alice.status,
        bob.status,
        eve.status,
        group.status,
        full.status,
        remove.status,
        replaced.status,
        deleted.status,
        recreated.status,
        group_deleted.status,
        group_missing.status,
    ];
    assert_eq!(
        statuses,
        [201, 201, 201, 201, 200, 200, 200, 204, 201, 204, 404]
    );
    assert_eq!(full_state["displayName"], "Readers");
    assert_eq!(full_state["members"].as_array().map(Vec::len), Some(2));
    assert_eq!(replaced_user["active"], false);
    assert!(empty && retained_owner && alice_id != recreated_id);
    Ok(json!({
        "statuses":statuses,
        "renamed":full_state["displayName"],
        "membersAfterFullPatch":full_state["members"].as_array().map(Vec::len),
        "replacedName":replaced_user["displayName"],"active":replaced_user["active"],
        "removedFromGroup":empty,"retainedOwner":retained_owner,"newResource":alice_id != recreated_id,
    }))
}

async fn scim_protocol_owner(database: &MssqlDatabase, resource: &str) -> AuthResult<String> {
    let model = MssqlRelation {
        table: "scimUser",
        schema: None,
        id: "id",
    };
    let scoped = [("id", MssqlComparison::Equal(&resource))];
    let row = model
        .find_many(
            &mut database.connect().await?,
            &["userId"],
            MssqlFilter {
                all: &scoped,
                any: &[],
            },
            None,
            Some(1),
            None,
        )
        .await?
        .pop()
        .ok_or_else(|| AuthError::internal("Missing SCIM resource"))?;
    row.try_get::<&str, _>("userId")
        .map_err(|error| DatabaseError::Query(error.to_string()))?
        .map(str::to_owned)
        .ok_or_else(|| AuthError::internal("Missing SCIM identity"))
}

async fn exercise_managed_scim(store: &MssqlStore) -> AuthResult<Value> {
    store.migrate_scim(false).await?;
    let mut connection = store.database().connect().await?;
    execute(
        &mut connection,
        r#"
        ALTER TABLE [scimGroup] ADD CONSTRAINT [legacy_scim_externalIdKey] UNIQUE ([externalIdKey]);
    "#,
    )
    .await?;
    store.migrate_scim(true).await?;
    store.migrate_scim(true).await?;
    let model = MssqlRelation {
        table: "scimGroup",
        schema: None,
        id: "id",
    };
    let timestamp = "2024-01-01T00:00:00.000Z";
    for (id, name, key) in [
        ("scim-group-a", "Group A", "order-a"),
        ("scim-group-b", "Group B", "order-b"),
    ] {
        _ = model
            .insert(
                &mut connection,
                &[
                    ("id", &id),
                    ("connectionId", &"scim-group-connection"),
                    ("provisioningDomainId", &"group-domain"),
                    ("revision", &0_i32),
                    ("displayName", &name),
                    ("displayNameKey", &key),
                    ("orderKey", &key),
                    ("createdAt", &timestamp),
                    ("updatedAt", &timestamp),
                ],
            )
            .await?;
    }
    let page = store
        .list_scim_groups("scim-group-connection", &[], 1, 1)
        .await?;
    assert_eq!(page.total_results, 2);
    assert_eq!(
        page.groups.first().map(|group| group.display_name.as_str()),
        Some("Group B")
    );
    assert!(
        store
            .get_scim_group("scim-group-a", "wrong-connection")
            .await?
            .is_none()
    );

    let now = chrono::Utc::now();
    let data = CreateScimManagedConnection {
        creation_request_id: "rust-mssql-managed-create".into(),
        connection_id: "rust-mssql-managed".into(),
        provisioning_domain_id: "mssql-managed-domain".into(),
        actor_id: "operator".into(),
        credential_id: "mssql-first-credential".into(),
        token_digest: "fixture-first-digest".into(),
        serialized_scopes: r#"["scim.users.read"]"#.into(),
        created_at: now,
        expires_at: now + chrono::Duration::days(1),
    };
    let (a, b) = tokio::join!(
        store.create_scim_managed_connection(data.clone()),
        store.create_scim_managed_connection(data.clone()),
    );
    let (created, rejected) = match (a, b) {
        (Ok(created), Err(error)) | (Err(error), Ok(created)) => (created, error),
        _ => return Err(AuthError::internal("Expected one managed creation")),
    };
    assert!(matches!(rejected, AuthError::Api { status: 409, .. }));
    let scope = (&data.connection_id, &data.provisioning_domain_id);
    assert_eq!(created.connection.revision, 2);
    assert!(
        store
            .find_scim_active_managed_connection(&created.connection.id)
            .await?
            .is_some()
    );
    store
        .record_scim_credential_use(&created.credential.id, None, now)
        .await?;
    store
        .record_scim_credential_use(
            &created.credential.id,
            None,
            now + chrono::Duration::seconds(1),
        )
        .await?;
    let touched = store
        .find_scim_managed_credential(&data.credential_id)
        .await?
        .ok_or_else(|| AuthError::internal("Expected persisted credential"))?;
    assert_eq!(
        touched.last_used_at.map(|value| value.timestamp_millis()),
        Some(now.timestamp_millis())
    );

    let rotate = RotateScimManagedCredential {
        connection_id: data.connection_id.clone(),
        provisioning_domain_id: data.provisioning_domain_id.clone(),
        actor_id: data.actor_id.clone(),
        credential_id: "mssql-second-credential".into(),
        token_digest: "fixture-second-digest".into(),
        serialized_scopes: data.serialized_scopes.clone(),
        expires_at: data.expires_at,
        created_at: now + chrono::Duration::seconds(2),
        max_active_credentials: 2,
    };
    let rotated = store
        .rotate_scim_managed_credential(rotate.clone())
        .await?
        .ok_or_else(|| AuthError::internal("Expected rotated credential"))?;
    assert_ne!(
        rotated.credential.active_slot_key,
        created.credential.active_slot_key
    );
    assert!(matches!(
        store
            .rotate_scim_managed_credential(RotateScimManagedCredential {
                credential_id: "mssql-over-quota".into(),
                ..rotate
            })
            .await,
        Err(AuthError::Api { status: 409, .. })
    ));
    let revoke = RevokeScimManagedCredential {
        connection_id: data.connection_id.clone(),
        provisioning_domain_id: data.provisioning_domain_id.clone(),
        credential_id: data.credential_id.clone(),
        actor_id: data.actor_id.clone(),
    };
    let revoked = store
        .revoke_scim_managed_credential(revoke.clone())
        .await?
        .ok_or_else(|| AuthError::internal("Expected revoked credential"))?;
    assert_eq!(
        store
            .revoke_scim_managed_credential(revoke)
            .await?
            .map(|row| row.revision),
        Some(revoked.revision)
    );
    let state = store
        .get_scim_managed_connection(scope.0, scope.1)
        .await?
        .ok_or_else(|| AuthError::internal("Missing managed state"))?;
    let page = store
        .list_scim_managed_connection_events(
            scope.0,
            scope.1,
            ScimManagedConnectionEventQuery {
                limit: 3,
                offset: 1,
                descending: true,
            },
        )
        .await?
        .ok_or_else(|| AuthError::internal("Missing managed events"))?;
    let mut statuses: Vec<_> = state
        .credentials
        .into_iter()
        .map(|credential| credential.status)
        .collect();
    statuses.sort_unstable();
    let observed = json!({
        "revision": state.connection.revision, "status": state.connection.status, "credentials": statuses,
        "total": page.total, "events": page.events.into_iter().map(|event| [json!(event.sequence), json!(event.kind)]).collect::<Vec<_>>(),
    });

    let binding = store
        .active_scim_connection_binding(scope.0, scope.1, "mssql-managed-binding-key")
        .await?;
    let lease = store
        .acquire_scim_decommission_lease(binding.clone())
        .await?
        .ok_or_else(|| AuthError::internal("Expected acquired binding lease"))?;
    assert!(
        store
            .acquire_scim_decommission_lease(binding)
            .await?
            .is_none()
    );
    store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                let owner = lease
                    .decommission_lease_id
                    .as_deref()
                    .ok_or_else(|| AuthError::internal("Missing lease"))?;
                assert!(tx.renew_scim_decommission_lease(&lease, owner).await?);
                assert!(
                    tx.fence_scim_connection(&lease.connection_id, &lease.connection_key)
                        .await
                        .is_err()
                );
                let checkpoint = tx
                    .advance_scim_decommission(&lease, owner, Some("cursor-user"), 2, false)
                    .await?
                    .ok_or_else(|| AuthError::internal("Expected finished binding"))?;
                assert_eq!(checkpoint.decommission_status, "complete");
                assert_eq!(checkpoint.decommission_reconciled_user_count, 2);
                assert_eq!(checkpoint.decommission_batch_count, 1);
                assert!(checkpoint.decommission_lease_id.is_none());
                Ok(Box::new(()) as BoxedTransactionValue)
            })
        }))
        .await?;

    let retire = DecommissionScimManagedConnection {
        connection_id: data.connection_id,
        provisioning_domain_id: data.provisioning_domain_id,
        actor_id: data.actor_id,
    };
    let retiring = store
        .decommission_scim_managed_connection(retire.clone(), false)
        .await?
        .ok_or_else(|| AuthError::internal("Expected retiring state"))?;
    assert_eq!(retiring.status, "decommissioning");
    assert!(
        store
            .find_scim_active_managed_connection(&retiring.id)
            .await?
            .is_none()
    );
    let credential = store
        .find_scim_managed_credential(&rotated.credential.credential_id)
        .await?
        .ok_or_else(|| AuthError::internal("Expected retained retired credential"))?;
    assert_eq!(credential.status, "decommissioned");
    let retired = store
        .decommission_scim_managed_connection(retire, true)
        .await?
        .ok_or_else(|| AuthError::internal("Expected terminal state"))?;
    assert_eq!(retired.status, "decommissioned");
    Ok(observed)
}

async fn exercise_http_store(database: &MssqlDatabase) -> AuthResult<Value> {
    const BASE: &str = "http://fixture.example.test";
    let config = AuthConfig::new("local-sql-server-parity-secret-for-verification").base_url(BASE);
    let auth = Alibi::<MssqlSchema>::new(config.clone())
        .store(MssqlStore::new(config, database.clone()))
        .plugin(EmailPasswordPlugin::new())
        .build()
        .await?;
    let call = async |method, path: &str, body: Option<Vec<u8>>, cookie: Option<&str>| {
        let mut headers = HashMap::from([("origin".to_owned(), BASE.to_owned())]);
        if body.is_some() {
            _ = headers.insert("content-type".into(), "application/json".into());
        }
        if let Some(cookie) = cookie {
            _ = headers.insert("cookie".into(), cookie.into());
        }
        auth.handle_request(AuthRequest::from_parts(
            method,
            format!("/api/auth{path}"),
            headers,
            body,
            HashMap::new(),
        ))
        .await
    };
    let signup = call(HttpMethod::Post, "/sign-up/email", Some(serde_json::to_vec(&json!({
        "email": "rust-http-sql-server@example.test", "name": "HTTP user", "password": "local-password-12345",
    }))?), None).await?;
    let output: Value = serde_json::from_slice(&signup.body)?;
    let user_id = output["user"]["id"]
        .as_str()
        .ok_or_else(|| AuthError::internal("Missing user ID"))?;
    let accounts = auth.store().get_user_accounts(user_id).await?;
    let cookie = signup
        .headers
        .get_all("set-cookie")
        .find(|value| value.starts_with("better-auth.session_token="))
        .and_then(|value| value.split(';').next())
        .ok_or_else(|| AuthError::internal("Missing session cookie"))?;
    let session = call(HttpMethod::Get, "/get-session", None, Some(cookie)).await?;
    let authenticated: Value = serde_json::from_slice(&session.body)?;
    let signout = call(HttpMethod::Post, "/sign-out", None, Some(cookie)).await?;
    let after = call(HttpMethod::Get, "/get-session", None, Some(cookie)).await?;
    Ok(json!({
        "signup": signup.status, "session": session.status, "signout": signout.status,
        "name": output["user"]["name"],
        "tokenMatches": authenticated["session"]["token"].is_string() && output["token"] == authenticated["session"]["token"],
        "ownedCredential": accounts.iter().any(|account| account.provider_id() == "credential" && account.user_id() == user_id),
        "signedOut": serde_json::from_slice::<Value>(&after.body)?.is_null(),
    }))
}

async fn exercise_oauth_upgrade(store: &MssqlStore) -> AuthResult<()> {
    let database = store.database();
    let schema = database.default_schema().await?;
    let qualified_schema = schema.replace(']', "]]");
    let client = format!("[{qualified_schema}].[oauthClient]");
    let link = format!("[{qualified_schema}].[oauthClientResource]");
    let mut connection = database.connect().await?;
    execute(&mut connection, &format!(
        "CREATE TABLE {client} ([id] varchar(36) NOT NULL PRIMARY KEY, [clientId] varchar(255) NOT NULL UNIQUE);
         INSERT INTO {client} ([id], [clientId]) VALUES ('legacy-id', 'legacy-client');",
    )).await?;
    let required = store.migrate_oauth_provider().await.unwrap_err();
    assert!(required.to_string().contains("redirectUris"));
    let tables = database.tables(false).await?;
    assert!(
        tables
            .iter()
            .find(|table| table.name == "oauthClient"
                && table.schema.as_deref() == Some(schema.as_str()))
            .is_some_and(|table| table.columns.len() == 2)
    );
    execute(
        &mut connection,
        &format!("ALTER TABLE {client} ADD [redirectUris] varchar(8000) NOT NULL DEFAULT '[]'",),
    )
    .await?;
    store.migrate_oauth_provider().await?;
    let row = store
        .get_oauth_client("legacy-client")
        .await?
        .ok_or_else(|| AuthError::internal("Expected a retained OAuth client"))?;
    assert_eq!(row.id, "legacy-id");
    assert_eq!(row.metadata["redirect_uris"], json!([]));
    let row = connection
        .query(
            format!("SELECT [disabled] FROM {client} WHERE [id] = 'legacy-id'"),
            &[],
        )
        .await
        .map_err(|error| DatabaseError::Query(error.to_string()))?
        .into_row()
        .await
        .map_err(|error| DatabaseError::Query(error.to_string()))?
        .ok_or_else(|| AuthError::internal("Expected the legacy OAuth client"))?;
    assert_eq!(
        row.try_get::<i16, _>("disabled")
            .map_err(|error| DatabaseError::Query(error.to_string()))?,
        None
    );
    let metadata = database.tables(false).await?;
    assert!(metadata.iter().any(|table| {
        table.name == "oauthClient"
            && table.schema.as_deref() == Some(schema.as_str())
            && table
                .columns
                .iter()
                .any(|column| column.name == "disabled" && column.has_default_value)
    }));

    let key = "[oauthClientResource_clientId_resourceId_uidx]";
    execute(
        &mut connection,
        &format!(
            "DROP INDEX {key} ON {link}; CREATE INDEX {key} ON {link} ([resourceId], [clientId]);",
        ),
    )
    .await?;
    let conflict = store.migrate_oauth_provider().await.unwrap_err();
    assert!(
        conflict
            .to_string()
            .contains("oauthClientResource_clientId_resourceId_uidx")
    );
    execute(&mut connection, &format!("DROP INDEX {key} ON {link}")).await?;
    let (left, right) = tokio::join!(
        store.migrate_oauth_provider(),
        store.migrate_oauth_provider()
    );
    left?;
    right?;
    Ok(())
}

async fn exercise_oauth_references(
    store: &MssqlStore,
) -> Result<Value, Box<dyn std::error::Error>> {
    let database = store.database();
    let mut connection = database.connect().await?;
    let snapshots = connection
        .simple_query(include_str!(
            "compat/fixtures/mssql-host/oauth-deletion.sql"
        ))
        .await?
        .into_results()
        .await?;
    let mut output = Vec::new();
    for snapshot in snapshots {
        let [row] = snapshot.as_slice() else {
            return Err("Expected one OAuth deletion snapshot".into());
        };
        let mut data = serde_json::Map::new();
        for column in row.columns() {
            let name = column.name();
            let value = if name == "step" {
                json!(row.try_get::<&str, _>(name)?)
            } else {
                json!(row.try_get::<i32, _>(name)?)
            };
            _ = data.insert(name.into(), value);
        }
        output.push(data);
    }

    let owner = store
        .create_user(
            CreateUser::new()
                .with_name("Consume trigger")
                .with_email("trigger-consume@example.test"),
        )
        .await?;
    let row = database
        .transaction(async |connection| {
            execute(connection, "SET XACT_ABORT ON").await?;
            let users = MssqlRelation {
                schema: None,
                table: "user",
                id: "id",
            };
            let conditions = [("id", MssqlComparison::Equal(&owner.id))];
            users
                .consume_one(
                    connection,
                    MssqlFilter {
                        all: &conditions,
                        any: &[],
                    },
                )
                .await
        })
        .await?
        .ok_or("Expected the consumed user preimage")?;
    assert_eq!(row.try_get::<&str, _>("id")?, Some(owner.id.as_str()));
    assert!(store.get_user_by_id(&owner.id).await?.is_none());
    Ok(json!(output))
}

async fn exercise_oauth_provider(
    store: &MssqlStore,
    expiry: chrono::DateTime<chrono::Utc>,
) -> AuthResult<Value> {
    let owner = store
        .create_user(
            CreateUser::new()
                .with_name("OAuth owner")
                .with_email("rust-oauth-owner@example.test"),
        )
        .await?;
    let now = chrono::Utc::now();
    let resource_id = "https://rust-oauth-resource.example.test";
    let resource = store.create_oauth_resource(CreateOAuthResource {
        identifier: resource_id.into(),
        metadata: json!({"name":"Graph","allowedScopes":["openid","profile"],"customClaims":{"tenant":"blue"}}),
        created_at: now,
    }).await?;
    let client_data = CreateOAuthClient {
        client_id: "rust-mssql-oauth-client".into(),
        user_id: Some(owner.id.clone()),
        client_secret: None,
        created_at: now,
        metadata: json!({
            "client_name":"OAuth fixture", "redirect_uris":["https://fixture.example.test/callback"],
            "scope":"openid profile","skip_consent":true,"metadata":{"label":"published"},
        }),
    };
    let registration = PersistOAuthClientRegistration {
        client: client_data.clone(),
        replacement: None,
        resources: vec![resource_id.into()],
        updated_at: now,
    };
    let mut conflicting = registration.clone();
    conflicting
        .resources
        .push("https://absent-resource.example.test".into());
    assert!(
        store
            .persist_oauth_client_registration(conflicting)
            .await
            .is_err()
    );
    assert!(
        store
            .get_oauth_client(&client_data.client_id)
            .await?
            .is_none()
    );
    let client = store
        .persist_oauth_client_registration(registration.clone())
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?
        .ok_or_else(|| AuthError::internal("Missing OAuth client"))?;
    assert!(
        store
            .has_oauth_client_resource(&client.client_id, resource_id)
            .await?
    );
    let mut replacement = registration;
    replacement.replacement = Some(OAuthClientRegistrationReplacement {
        discovery_id: "unrelated-owner".into(),
        existing_created_at: None,
    });
    let missing = store
        .persist_oauth_client_registration(replacement)
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    assert!(missing.is_none());
    let updated = store
        .update_oauth_client_metadata(&client.client_id, json!({"client_name":"Renamed"}), now)
        .await?
        .ok_or_else(|| AuthError::internal("Expected updated OAuth client"))?;
    assert_eq!(
        updated.metadata["redirect_uris"],
        client.metadata["redirect_uris"]
    );
    assert_eq!(updated.metadata["label"], "published");

    let external = store
        .create_oauth_client(CreateOAuthClient {
            client_id: "rust-mssql-oauth-other".into(),
            user_id: None,
            client_secret: None,
            metadata: json!({"redirect_uris":[]}),
            created_at: now,
        })
        .await?;
    let session = store
        .create_session(CreateSession {
            token: Some("rust-mssql-oauth-session".into()),
            additional_fields: Default::default(),
            user_id: owner.id.clone(),
            expires_at: expiry,
            ip_address: None,
            user_agent: None,
            impersonated_by: None,
            active_organization_id: None,
            active_team_id: None,
        })
        .await?;
    let refresh = store
        .create_oauth_token(
            OAuthTokenKind::Refresh,
            CreateOAuthToken {
                token: "rust-mssql-oauth-refresh".into(),
                client_id: external.client_id.clone(),
                user_id: Some(owner.id.clone()),
                session_id: Some(session.id.clone()),
                authorization_code_id: Some("rust-mssql-oauth-code".into()),
                created_at: now,
                expires_at: expiry,
                metadata: json!({"scopes":["openid"],"confirmation":{"jkt":"fixture-thumbprint"}}),
            },
        )
        .await?;
    let owned_refresh = store
        .create_oauth_token(
            OAuthTokenKind::Refresh,
            CreateOAuthToken {
                token: "rust-mssql-oauth-owned-refresh".into(),
                client_id: client.client_id.clone(),
                user_id: Some(owner.id.clone()),
                session_id: None,
                authorization_code_id: None,
                metadata: json!({"scopes":["openid"]}),
                created_at: now,
                expires_at: expiry,
            },
        )
        .await?;
    let other_access = CreateOAuthToken {
        token: "rust-mssql-oauth-standalone".into(),
        client_id: external.client_id.clone(),
        user_id: None,
        session_id: Some(session.id.clone()),
        authorization_code_id: None,
        metadata: json!({"scopes":["openid"]}),
        created_at: now,
        expires_at: expiry,
    };
    store
        .create_oauth_token(OAuthTokenKind::Access, other_access.clone())
        .await?;
    let cross_access = store
        .create_oauth_token(
            OAuthTokenKind::Access,
            CreateOAuthToken {
                token: "rust-mssql-oauth-linked".into(),
                metadata: json!({"scopes":["openid"],"refreshId":owned_refresh.id}),
                ..other_access.clone()
            },
        )
        .await?;
    let observed_session = session.id.clone();
    let observed_client = client.client_id.clone();
    let tx: BoxedTransactionValue = store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                assert!(tx.get_oauth_client(&observed_client).await?.is_some());
                let access = tx
                    .list_oauth_tokens_for_session(OAuthTokenKind::Access, &observed_session)
                    .await?;
                Ok(Box::new(access.len()) as BoxedTransactionValue)
            })
        }))
        .await?;
    assert_eq!(tx.downcast::<usize>().ok().as_deref(), Some(&2));

    let (a, b) = tokio::join!(
        store.claim_oauth_refresh_rotation_by_id(&refresh.id, now, Some(expiry)),
        store.claim_oauth_refresh_rotation(&refresh.token, now, Some(expiry)),
    );
    let rotation_winners = [a?, b?].into_iter().filter(|won| *won).count();
    let digest = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    let (a, b) = tokio::join!(
        store.claim_oauth_client_assertion(digest, expiry),
        store.claim_oauth_client_assertion(digest, expiry),
    );
    assert_ne!(a?, b?);
    let rotated = store
        .get_oauth_token(OAuthTokenKind::Refresh, &refresh.token)
        .await?
        .ok_or_else(|| AuthError::internal("Expected rotated OAuth token"))?;
    store.delete_session(&session.token).await?;
    let active = store
        .get_oauth_token(OAuthTokenKind::Refresh, &refresh.token)
        .await?
        .ok_or_else(|| AuthError::internal("Deleting a session should keep the refresh grant"))?;
    assert_eq!(active.session_id, None);
    store.delete_user(&owner.id).await?;
    assert!(store.get_oauth_client(&client.client_id).await?.is_none());
    assert!(
        store
            .get_oauth_token(OAuthTokenKind::Refresh, &refresh.token)
            .await?
            .is_none()
    );
    assert!(
        store
            .get_oauth_token(OAuthTokenKind::Refresh, &owned_refresh.token)
            .await?
            .is_none()
    );
    assert!(
        store
            .get_oauth_token(OAuthTokenKind::Access, &cross_access.token)
            .await?
            .is_none()
    );
    let standalone = store
        .get_oauth_token(OAuthTokenKind::Access, &other_access.token)
        .await?
        .ok_or_else(|| AuthError::internal("Expected unrelated access token"))?;
    assert_eq!(standalone.session_id, None);
    store.delete_oauth_client(&external.client_id).await?;
    assert!(
        store
            .get_oauth_token(OAuthTokenKind::Access, &other_access.token)
            .await?
            .is_none()
    );
    Ok(json!({
        "scopes": client.metadata["scope"], "skipConsent": client.metadata["skip_consent"],
        "nativeRedirects": client.metadata["redirect_uris"], "extension": client.metadata["label"],
        "resourceScopes": resource.metadata["allowedScopes"], "resourceClaims": resource.metadata["customClaims"],
        "resourceEnabled": resource.metadata["disabled"] == false,
        "tokenConfirmation": rotated.metadata["confirmation"], "rotationWinners": rotation_winners,
    }))
}

fn sso_fixture_provider(key: &str, owner: &str) -> SsoProvider {
    SsoProvider {
        id: String::new(),
        provider_id: key.into(),
        issuer: "https://provider.example.test".into(),
        domain: "tenant.example.test".into(),
        user_id: Some(owner.into()),
        organization_id: None,
        oidc_config: None,
        saml_config: None,
        domain_verified: None,
        additional_fields: Default::default(),
    }
}

fn sso_fixture_config(table: &str, columns: &[(&str, &str)]) -> AuthConfig {
    let mut config = AuthConfig::new("local-sql-server-parity-secret-for-verification");
    config.advanced.database.sso_provider = Some(alibi::config::SsoProviderDatabaseConfig {
        table_name: table.into(),
        columns: columns
            .iter()
            .map(|(from, to)| ((*from).into(), (*to).into()))
            .collect(),
    });
    config
}

async fn sso_fixture_layout(database: &MssqlDatabase, table: &str) -> AuthResult<Value> {
    let schema = database.default_schema().await?;
    let table = database
        .tables(false)
        .await?
        .into_iter()
        .find(|row| row.name == table && row.schema.as_deref() == Some(schema.as_str()))
        .ok_or_else(|| AuthError::internal("Expected a mapped SQL Server SSO table"))?;
    let columns = table
        .columns
        .iter()
        .filter(|column| {
            ["display label", "domainCheck", "backfilledNote"].contains(&column.name.as_str())
        })
        .map(|column| {
            json!([
                column.name,
                column.data_type,
                column.is_nullable,
                column.has_default_value
            ])
        })
        .collect::<Vec<_>>();
    Ok(json!(columns))
}

async fn exercise_mapped_sso(
    canonical: &MssqlStore,
    database: &MssqlDatabase,
    owner: &str,
) -> AuthResult<Value> {
    use alibi::field_policy::FieldConfig;

    let mut config = sso_fixture_config(
        "ssoMappedFixture",
        &[
            ("provider_id", "providerKey"),
            ("domain", "tenantDomain"),
            ("domain_verified", "domainCheck"),
        ],
    );
    let mut label = FieldConfig::new(json!({"type": "string"}))
        .field_name("display label")
        .default_value(JsValue::String("application default".into()));
    label.required = true;
    config
        .advanced
        .database
        .sso_provider_fields
        .0
        .insert("label".into(), label);
    let fresh = MssqlStore::new(config.clone(), database.clone());
    fresh.migrate_sso(false).await?;
    let fresh_layout = sso_fixture_layout(database, "ssoMappedFixture").await?;
    let provider = fresh
        .create_sso_provider(sso_fixture_provider("mapped", owner))
        .await?;
    assert_eq!(provider.additional_fields["label"], "application default");
    assert_eq!(provider.domain_verified, None);

    let mut note = FieldConfig::new(json!({"type": "string"}))
        .field_name("backfilledNote")
        .default_value(JsValue::String("it's retained".into()));
    note.required = true;
    config
        .advanced
        .database
        .sso_provider_fields
        .0
        .insert("note".into(), note);
    let upgraded = MssqlStore::new(config, database.clone());
    let (left, right) = tokio::join!(upgraded.migrate_sso(true), upgraded.migrate_sso(true));
    left?;
    right?;
    assert!(
        upgraded
            .mark_sso_domain_verified(&provider.id, &provider.domain)
            .await?
    );
    let saved = upgraded
        .get_sso_provider("mapped")
        .await?
        .ok_or_else(|| AuthError::internal("Expected the original mapped SSO provider"))?;
    let upgraded_layout = sso_fixture_layout(database, "ssoMappedFixture").await?;

    canonical.migrate_sso(true).await?;
    let old = canonical
        .create_sso_provider(sso_fixture_provider("old", owner))
        .await?;
    assert!(
        canonical
            .mark_sso_domain_verified(&old.id, &old.domain)
            .await?
    );
    let swapped = sso_fixture_config(
        "ssoMigratedFixture",
        &[
            ("issuer", "domain"),
            ("domain", "issuer"),
            ("user_id", "ownerId"),
            ("domain_verified", "domainCheck"),
        ],
    );
    let mut unsafe_config = swapped.clone();
    let mut unsafe_column = FieldConfig::new(json!({"type": "string"}));
    unsafe_column.required = true;
    unsafe_config
        .advanced
        .database
        .sso_provider_fields
        .0
        .insert("requiredWithoutDefault".into(), unsafe_column);
    let failure = MssqlStore::new(unsafe_config, database.clone())
        .migrate_sso(true)
        .await;
    assert!(
        failure
            .unwrap_err()
            .to_string()
            .contains("requiredWithoutDefault")
    );
    assert!(canonical.get_sso_provider("old").await?.is_some());

    let swapped = MssqlStore::new(swapped, database.clone());
    swapped.migrate_sso(false).await?;
    swapped.migrate_sso(true).await?;
    let swapped_row = swapped
        .get_sso_provider("old")
        .await?
        .ok_or_else(|| AuthError::internal("Expected the renamed SSO provider"))?;
    assert_eq!(
        (&swapped_row.id, &swapped_row.issuer, &swapped_row.domain),
        (&old.id, &old.issuer, &old.domain)
    );
    assert_eq!(swapped_row.domain_verified, Some(true));
    assert_eq!(swapped.count_sso_providers_by_user(owner).await?, 1);
    let restored = MssqlStore::new(
        sso_fixture_config("ssoMigratedFixture", &[]),
        database.clone(),
    );
    restored.migrate_sso(true).await?;
    let restored_row = restored
        .get_sso_provider("old")
        .await?
        .ok_or_else(|| AuthError::internal("Expected the restored SSO column layout"))?;
    assert_eq!(
        (restored_row.issuer, restored_row.domain),
        (swapped_row.issuer, swapped_row.domain)
    );

    Ok(json!({
        "fresh": fresh_layout,
        "upgraded": upgraded_layout,
        "label": saved.additional_fields["label"],
        "note": saved.additional_fields["note"],
        "verified": saved.domain_verified,
    }))
}

async fn exercise_serial_plugin_schemas(database: &MssqlDatabase) -> AuthResult<()> {
    let mut config = sso_fixture_config(
        "ssoMappedFixture",
        &[
            ("id", "provider identity"),
            ("user_id", "ownerId"),
            ("domain_verified", "verified"),
        ],
    );
    config.advanced.database.generate_id = Some(alibi::config::DatabaseIdStrategy::Serial);
    config.advanced.database.two_factor = Some(factor_fixture_mapping());
    config.verification.database = Some(mapped_verification::mapping());
    let store = MssqlStore::new(config, database.clone());
    store.migrate_core().await?;
    mapped_verification::exercise_serial(&store).await?;
    store.migrate_sso(false).await?;
    let owner = store
        .create_user(
            CreateUser::default()
                .with_name("Serial owner")
                .with_email("serial-sso@example.test"),
        )
        .await?;
    let provider = store
        .create_sso_provider(sso_fixture_provider("serial", &owner.id))
        .await?;
    assert!(provider.id.parse::<i32>().is_ok());
    assert_eq!(provider.user_id.as_deref(), Some(owner.id.as_str()));
    store.migrate_sso(true).await?;
    assert!(
        store
            .mark_sso_domain_verified(&provider.id, &provider.domain)
            .await?
    );
    assert_eq!(
        store
            .get_sso_provider("serial")
            .await?
            .and_then(|row| row.domain_verified),
        Some(true)
    );
    store.migrate_two_factor().await?;
    let factor = store
        .create_two_factor(CreateTwoFactor {
            user_id: owner.id.clone(),
            secret: "serial-factor".into(),
            backup_codes: "serial-codes".into(),
            verified: Some(false),
            ..Default::default()
        })
        .await?;
    assert!(factor.id.parse::<i32>().is_ok());
    assert_eq!(factor.user_id, owner.id);
    assert_eq!(factor.verified, Some(false));
    store.migrate_two_factor().await?;
    store.migrate_oauth_provider().await?;
    store.migrate_oauth_provider().await?;
    let client = store
        .create_oauth_client(CreateOAuthClient {
            client_id: "serial-oauth-client".into(),
            user_id: Some(owner.id.clone()),
            client_secret: None,
            created_at: chrono::Utc::now(),
            metadata: json!({"redirect_uris": ["https://fixture.example.test/callback"]}),
        })
        .await?;
    assert!(client.id.parse::<i32>().is_ok());
    let users = MssqlRelation {
        schema: None,
        table: "user",
        id: "id",
    };
    let conditions = [("id", MssqlComparison::Equal(&owner.id))];
    let row = users
        .consume_one(
            &mut database.connect().await?,
            MssqlFilter {
                all: &conditions,
                any: &[],
            },
        )
        .await?
        .ok_or_else(|| AuthError::internal("Expected a consumed serial ID"))?;
    let id = row
        .try_get::<i32, _>("id")
        .map_err(|error| DatabaseError::Query(error.to_string()))?;
    assert_eq!(
        id.map(|id| id.to_string()).as_deref(),
        Some(owner.id.as_str())
    );
    assert!(store.get_oauth_client(&client.client_id).await?.is_none());
    Ok(())
}

fn factor_fixture_mapping() -> alibi::config::TwoFactorDatabaseConfig {
    alibi::config::TwoFactorDatabaseConfig {
        table_name: "twoFactorMappedFixture".into(),
        columns: [
            ("id".into(), "factorKey".into()),
            ("user_id".into(), "ownerId".into()),
            ("secret".into(), "backupCodes".into()),
            ("backup_codes".into(), "secret".into()),
            ("failed_verification_count".into(), "attemptCount".into()),
        ]
        .into(),
    }
}

async fn exercise_mapped_two_factor(canonical: &MssqlStore, owner: &str) -> AuthResult<()> {
    let old = canonical
        .get_two_factor_by_user_id(owner)
        .await?
        .ok_or_else(|| AuthError::internal("Expected the canonical Two Factor credential"))?;
    let database = canonical.database();
    let mut config = AuthConfig::new("local-sql-server-parity-secret-for-verification");
    config.advanced.database.two_factor = Some(factor_fixture_mapping());
    let mapped = MssqlStore::new(config, database.clone());
    mapped.migrate_two_factor().await?;
    mapped.migrate_two_factor().await?;
    let migrated = mapped
        .get_two_factor_by_user_id(owner)
        .await?
        .ok_or_else(|| AuthError::internal("Expected the migrated Two Factor credential"))?;
    assert_eq!(
        (migrated.id, migrated.secret, migrated.backup_codes),
        (old.id, old.secret, old.backup_codes)
    );
    assert_eq!(
        migrated.failed_verification_count,
        old.failed_verification_count
    );
    let schema = database.default_schema().await?;
    let tables = database.tables(false).await?;
    let table = tables
        .iter()
        .find(|table| {
            table.name == "twoFactorMappedFixture"
                && table.schema.as_deref() == Some(schema.as_str())
        })
        .ok_or_else(|| AuthError::internal("Expected the mapped Two Factor table"))?;
    for column in ["verified", "attemptCount"] {
        assert!(
            table
                .columns
                .iter()
                .any(|field| field.name == column && field.has_default_value)
        );
    }
    let indexes = database.indexes(&schema).await?;
    let indexes: Vec<_> = indexes
        .iter()
        .filter(|index| index.table == table.name)
        .collect();
    assert_eq!(indexes.len(), 3);
    for column in ["factorKey", "ownerId", "backupCodes"] {
        assert!(
            indexes
                .iter()
                .any(|index| index.columns.iter().any(|key| key.name == column))
        );
    }
    Ok(())
}

async fn exercise_sso_records(store: &MssqlStore, owner: &str) -> AuthResult<()> {
    store.migrate_sso(false).await?;
    let domain = "sso.example.test";
    let provider = store
        .create_sso_provider(SsoProvider {
            id: String::new(),
            provider_id: "rust-mssql-sso".into(),
            organization_id: None,
            issuer: "https://sso.example.test".into(),
            domain: domain.into(),
            user_id: Some(owner.into()),
            oidc_config: Some(r#"{"clientId":"program"}"#.into()),
            saml_config: None,
            domain_verified: None,
            additional_fields: Default::default(),
        })
        .await?;
    assert_eq!(provider.domain_verified, None);
    assert_eq!(store.count_sso_providers_by_user(owner).await?, 1);
    store.migrate_sso(true).await?;
    assert!(
        !store
            .mark_sso_domain_verified(&provider.id, "stale.example.test")
            .await?
    );
    assert!(store.mark_sso_domain_verified(&provider.id, domain).await?);
    let id = provider.id.clone();
    let namespace = provider.provider_id.clone();
    let user_id = owner.to_owned();
    store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                let locked = tx
                    .lock_sso_provider(&id, &namespace)
                    .await?
                    .ok_or_else(|| AuthError::internal("Expected a persisted SSO provider"))?;
                assert_eq!(locked.domain_verified, Some(true));
                tx.create_account(CreateAccount {
                    user_id,
                    provider_id: namespace,
                    account_id: "sso-mssql-subject".into(),
                    additional_fields: Default::default(),
                    access_token: None,
                    refresh_token: None,
                    id_token: None,
                    access_token_expires_at: None,
                    refresh_token_expires_at: None,
                    scope: None,
                    password: None,
                })
                .await?;
                Ok(Box::new(()) as BoxedTransactionValue)
            })
        }))
        .await?;
    let result = store
        .update_sso_provider(&provider.id, &provider.provider_id, &|current| {
            let mut provider = current.clone();
            provider.issuer = "https://updated-sso.example.test".into();
            Ok(SsoProviderUpdate {
                provider,
                identity_changed: true,
                authentication_boundary_changed: true,
                additional_field_changes: Default::default(),
            })
        })
        .await;
    assert!(matches!(result, Err(AuthError::Api { status: 409, .. })));
    assert_eq!(
        store
            .get_sso_provider(&provider.provider_id)
            .await?
            .map(|row| row.issuer),
        Some(provider.issuer)
    );
    assert!(
        !store
            .delete_sso_provider_and_accounts(&provider.id, "other-namespace")
            .await?
    );
    let id = provider.id.clone();
    let namespace = provider.provider_id.clone();
    store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                assert!(tx.delete_sso_provider_and_accounts(&id, &namespace).await?);
                Ok(Box::new(()) as BoxedTransactionValue)
            })
        }))
        .await?;
    assert!(
        store
            .get_sso_provider(&provider.provider_id)
            .await?
            .is_none()
    );
    assert!(
        store
            .get_account(&provider.provider_id, &"sso-mssql-subject".into())
            .await?
            .is_none()
    );
    Ok(())
}

async fn exercise_api_key_records(store: &MssqlStore, owner: &str) -> AuthResult<Value> {
    let input = CreateApiKey {
        reference_id: owner.to_owned(),
        config_id: "default".into(),
        name: Some("Quota".into()),
        prefix: Some("par_".into()),
        key_hash: "rust-mssql-api-key-quota".into(),
        start: Some("par_AA".into()),
        expires_at: None,
        remaining: Some(3.0),
        rate_limit_enabled: true,
        rate_limit_time_window: Some(60_000.0),
        rate_limit_max: Some(1.0),
        refill_interval: None,
        refill_amount: None,
        permissions: None,
        metadata: Some(r#"{"kind":"probe"}"#.into()),
        enabled: true,
    };
    let key = store.create_api_key(input.clone()).await?;
    let read = store
        .get_api_key_by_hash(&input.key_hash)
        .await?
        .ok_or_else(|| AuthError::internal("Expected a hashed key match"))?;
    assert_eq!(key.id, read.id);
    let allowed = store
        .consume_api_key_usage_from_snapshot(&key, true)
        .await?;
    assert!(
        matches!(allowed, ConsumeApiKeyResult::Allowed(key) if key.remaining == Some(2.0) && key.request_count == Some(1.0))
    );
    let denied = store
        .consume_api_key_usage_from_snapshot(&key, true)
        .await?;
    let denied_by_rate =
        matches!(denied, ConsumeApiKeyResult::RateLimited { try_again_in } if try_again_in > 0.0);
    let current = store
        .get_api_key_by_id(&key.id)
        .await?
        .ok_or_else(|| AuthError::internal("Expected the quota postimage"))?;
    let metadata = current
        .metadata
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?;
    let observed = json!({
        "startLength": current.start.as_ref().map(|start| start.len()),
        "metadata": metadata,
        "deniedByRate": denied_by_rate,
        "remainingAfterDenial": current.remaining,
        "requestsAfterDenial": current.request_count,
        "hasLastRequest": current.last_request.is_some(),
    });
    let outcome = store.consume_api_key_usage(&key.id, true).await?;
    assert!(matches!(outcome, ConsumeApiKeyResult::RateLimited { .. }));
    let outcome = store.consume_api_key_usage(&key.id, true).await?;
    assert!(matches!(outcome, ConsumeApiKeyResult::UsageExhausted));

    let filling = store
        .create_api_key(CreateApiKey {
            key_hash: "rust-mssql-api-key-refill".into(),
            remaining: Some(1.0),
            refill_interval: Some(60_000.0),
            refill_amount: Some(2.0),
            rate_limit_enabled: false,
            ..input.clone()
        })
        .await?;
    let old = chrono::Utc::now() - chrono::Duration::minutes(2);
    let filling = store
        .update_api_key(
            &filling.id,
            UpdateApiKey {
                last_refill_at: Some(Some(old.to_rfc3339())),
                ..Default::default()
            },
        )
        .await?;
    let (a, b) = tokio::join!(
        store.consume_api_key_usage_from_snapshot(&filling, true),
        store.consume_api_key_usage_from_snapshot(&filling, true),
    );
    assert!(matches!(a?, ConsumeApiKeyResult::Allowed(_)));
    assert!(matches!(b?, ConsumeApiKeyResult::Allowed(_)));
    let filled = store
        .get_api_key_by_id(&filling.id)
        .await?
        .ok_or_else(|| AuthError::internal("Expected the refill postimage"))?;
    assert_eq!(filled.remaining, Some(0.0));
    assert_ne!(filled.last_refill_at, filling.last_refill_at);
    let expired = store
        .create_api_key(CreateApiKey {
            key_hash: "rust-mssql-api-key-expired".into(),
            expires_at: Some(old.to_rfc3339()),
            ..input
        })
        .await?;
    assert_eq!(store.delete_expired_api_keys().await?, 1);
    assert!(store.get_api_key_by_id(&expired.id).await?.is_none());
    Ok(observed)
}

async fn exercise_organization_joins(
    store: &MssqlStore,
) -> Result<Value, Box<dyn std::error::Error>> {
    use alibi::plugins::organization::types::ListUserInvitationsQuery;
    use alibi::{endpoint::EndpointOptions, plugins::OrganizationPlugin};

    const OWNER_EMAIL: &str = "sql-join-owner@example.test";
    const INVITATION_EMAIL: &str = "sql-join-invitee@example.test";
    let owner = store
        .create_user(
            CreateUser::new()
                .with_name("Join owner")
                .with_email(OWNER_EMAIL),
        )
        .await?;
    let database = store.database();
    let mut connection = database.connect().await?;
    // VARCHAR foreign keys retain the spaces, and SQL Server pads equality operands.
    _ = connection.execute(r#"
        INSERT INTO [organization] ([id], [name], [slug], [createdAt])
        VALUES ('joined-org', 'Joined organization', 'joined-org', CURRENT_TIMESTAMP);
        INSERT INTO [member] ([id], [organizationId], [userId], [role], [createdAt])
        VALUES ('joined-member-a', 'joined-org ', @P1, 'member', CURRENT_TIMESTAMP),
            ('joined-member-b', 'joined-org  ', @P1, 'member', CURRENT_TIMESTAMP);
        INSERT INTO [team] ([id], [name], [memberCount], [organizationId], [createdAt])
        VALUES ('joined-team', 'Joined team', 2, 'joined-org', CURRENT_TIMESTAMP);
        INSERT INTO [teamMember] ([id], [teamId], [userId], [membershipKey], [createdAt])
        VALUES ('joined-team-a', 'joined-team ', @P1, 'joined-padded-a', CURRENT_TIMESTAMP),
            ('joined-team-b', 'joined-team  ', @P1, 'joined-padded-b', CURRENT_TIMESTAMP);
        INSERT INTO [invitation] ([id], [organizationId], [email], [status], [expiresAt], [inviterId])
        VALUES ('joined-pending', 'joined-org ', @P2, 'pending', DATEADD(day, -1, CURRENT_TIMESTAMP), @P1),
            ('joined-accepted', 'joined-org  ', @P2, 'accepted', CURRENT_TIMESTAMP, @P1);
        INSERT INTO [session] ([id], [token], [userId], [expiresAt], [createdAt], [updatedAt])
        VALUES ('joined-session-a', 'join-live-token', @P1, DATEADD(day, 1, CURRENT_TIMESTAMP),
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
            ('joined-session-b', 'join-expired-token', @P1, DATEADD(day, -1, CURRENT_TIMESTAMP),
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
        "#, &[&owner.id, &INVITATION_EMAIL]).await?;
    let row = connection
        .query(
            "SELECT DATALENGTH([organizationId]) FROM [member] WHERE [id] = 'joined-member-a'",
            &[],
        )
        .await?
        .into_row()
        .await?
        .ok_or("missing padded organization reference")?;
    assert_eq!(row.try_get::<i32, _>(0_usize)?, Some(11));

    let mut pages = Vec::new();
    for limit in [0, 1, 100] {
        let mut config = AuthConfig::new("local-sql-server-parity-secret-for-verification");
        config.advanced.database.default_find_many_limit = limit;
        let limited = MssqlStore::new(config, database.clone());
        let organizations = limited
            .list_user_organizations(&owner.id)
            .await?
            .into_iter()
            .map(|org| org.id)
            .collect::<Vec<_>>();
        let teams = limited
            .list_user_teams(&owner.id)
            .await?
            .into_iter()
            .map(|team| team.id)
            .collect::<Vec<_>>();
        pages.push(json!({"organizations": organizations, "teams": teams}));
    }

    let config = AuthConfig::new("local-sql-server-parity-secret-for-verification")
        .base_url("http://fixture.example.test");
    let auth = Alibi::<MssqlSchema>::new(config.clone())
        .store(MssqlStore::new(config, database.clone()))
        .plugin(OrganizationPlugin::new())
        .build()
        .await?;
    let endpoint = OrganizationPlugin::list_user_invitations_endpoint(&ListUserInvitationsQuery {
        email: Some(INVITATION_EMAIL.to_uppercase()),
    })?;
    let invitations = auth
        .dispatch_endpoint(endpoint, EndpointOptions::default())
        .await?
        .decode()?;
    let invitations = invitations
        .into_iter()
        .map(|invitation| json!(invitation.organization_name))
        .collect::<Vec<_>>();
    let tokens = [
        "join-live-token",
        "join-expired-token",
        "join-live-token",
        "missing-token",
    ]
    .map(str::to_owned);
    let mut matched = store
        .get_sessions_by_tokens(&tokens)
        .await?
        .into_iter()
        .map(|session| session.token)
        .collect::<Vec<_>>();
    matched.sort();
    let padded = store
        .get_sessions_by_tokens(&["join-live-token ".into()])
        .await?
        .len();
    Ok(
        json!({"pages": pages, "invitationOrganizations": invitations, "sessions": matched, "paddedSessions": padded}),
    )
}

async fn exercise_organization_records(
    store: &MssqlStore,
    owner: &str,
    expiry: chrono::DateTime<chrono::Utc>,
) -> AuthResult<Value> {
    store.migrate_organization(false, false).await?;
    let org = store
        .create_organization(
            CreateOrganization::new("Parity organization", "rust-organization")
                .with_metadata(json!({"region":"west"})),
        )
        .await?;
    let first = store
        .create_invitation(CreateInvitation::new(
            &org.id,
            "expired@example.test",
            "member",
            owner,
            chrono::Utc::now() - chrono::Duration::minutes(1),
        ))
        .await?;
    assert_eq!(first.team_id, None);

    let guest = store
        .create_user(
            CreateUser::new()
                .with_email("guest-rust-mssql@example.test")
                .with_name("Guest"),
        )
        .await?;
    let alternate = store
        .create_user(
            CreateUser::new()
                .with_email("alt-rust-mssql@example.test")
                .with_name("Alternate"),
        )
        .await?;
    prepare_legacy_team(store.database(), &org.id, [owner, &guest.id]).await?;
    let (a, b) = tokio::join!(
        store.migrate_organization(true, true),
        store.migrate_organization(true, true)
    );
    a?;
    b?;
    let schema = store.database().default_schema().await?;
    let indexes = store.database().indexes(&schema).await?;
    assert!(indexes.iter().any(|index| {
        index.table == "teamMember"
            && index.name == "teamMember_membershipKey_uidx"
            && index.unique
            && index.partial
            && index.valid
    }));
    assert!(matches!(
        store
            .add_team_member("legacy-team", &alternate.id, Some(3.0))
            .await?,
        AddTeamMemberResult::Added(_)
    ));
    assert_eq!(
        store
            .get_team(Some(&org.id), "legacy-team")
            .await?
            .map(|team| team.member_count),
        Some(3)
    );
    store
        .create_member(CreateMember::new(&org.id, owner, "owner"))
        .await?;
    store
        .create_member(CreateMember::new(&org.id, &guest.id, "member,auditor"))
        .await?;
    store
        .create_member(CreateMember::new(
            &org.id,
            &alternate.id,
            "member,auditor-extra",
        ))
        .await?;
    let (members, total) = store
        .query_organization_members_page(&MemberPageQuery {
            organization_id: org.id.clone(),
            sort_by: Some("role".into()),
            sort_direction: Some("desc".into()),
            limit: Some(1.0),
            offset: Some(1.0),
            filter_field: Some("role".into()),
            filter_operator: Some("contains".into()),
            filter_value: Some("auditor".into()),
        })
        .await?;
    let role = store
        .create_organization_role(CreateOrganizationRole {
            organization_id: org.id.clone(),
            role: "auditor".into(),
            permission: [
                ("team".into(), vec!["read".into()]),
                ("10".into(), vec!["ten".into()]),
                ("organization".into(), vec!["read".into()]),
                ("2".into(), vec!["two".into()]),
            ]
            .into_iter()
            .collect(),
        })
        .await?;
    assert_eq!(store.count_organization_roles(&org.id).await?, 1);
    assert!(
        store
            .has_organization_role_members(&org.id, "auditor")
            .await?
    );
    assert!(
        !store
            .has_organization_role_members(&org.id, "audit")
            .await?
    );
    let role = store
        .get_organization_role(&org.id, &OrganizationRoleSelector::Id(role.id))
        .await?
        .ok_or_else(|| AuthError::internal("Expected a role"))?;
    for _ in 0..2 {
        store
            .create_organization_role(CreateOrganizationRole {
                organization_id: org.id.clone(),
                role: "temporary".into(),
                permission: Default::default(),
            })
            .await?;
    }
    let duplicates = OrganizationRoleSelector::Name("temporary".into());
    assert!(store.delete_organization_role(&org.id, &duplicates).await?);
    assert!(
        store
            .get_organization_role(&org.id, &duplicates)
            .await?
            .is_none()
    );
    let updated = store
        .update_organization(
            &org.id,
            UpdateOrganization {
                metadata: Some(json!(null)),
                ..Default::default()
            },
        )
        .await?;
    let team = store
        .create_team(CreateTeam {
            name: "Restricted".into(),
            organization_id: org.id.clone(),
            updated_at: None,
        })
        .await?;
    let remaining = store
        .create_team(CreateTeam {
            name: "Remaining".into(),
            organization_id: org.id.clone(),
            updated_at: None,
        })
        .await?;
    let (a, b) = tokio::join!(
        store.add_team_member(&team.id, &guest.id, Some(1.0)),
        store.add_team_member(&team.id, &alternate.id, Some(1.0)),
    );
    let (a, b) = (a?, b?);
    let seats = [a, b]
        .into_iter()
        .filter(|result| matches!(result, AddTeamMemberResult::Added(_)))
        .count();
    let occupied = store.list_team_members(&team.id).await?;
    let [member] = occupied.as_slice() else {
        return Err(AuthError::internal("Expected one team member"));
    };
    let repeated = matches!(store.add_team_member(&team.id, &member.user_id, Some(0.0)).await?, AddTeamMemberResult::Existing(row) if row.id == member.id);
    let released = store.remove_team_member(&team.id, &member.user_id).await?;
    let room = store
        .get_team(Some(&org.id), &team.id)
        .await?
        .ok_or_else(|| AuthError::internal("Expected a team"))?;
    let org_id = org.id.clone();
    let team_id = team.id.clone();
    let guest_id = guest.id.clone();
    let failed = store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                assert!(tx.get_team(&org_id, &team_id).await?.is_some());
                assert!(matches!(
                    tx.add_team_member(&team_id, &guest_id, Some(1.0)).await?,
                    AddTeamMemberResult::Added(_)
                ));
                tx.create_member(CreateMember::new(&org_id, &guest_id, "temporary"))
                    .await?;
                Err(AuthError::internal("Rollback organization changes"))
            })
        }))
        .await;
    assert!(failed.is_err());
    assert!(store.list_team_members(&team.id).await?.is_empty());
    assert_eq!(store.count_organization_members(&org.id).await?, 3);

    let mut invitation =
        CreateInvitation::new(&org.id, "next@example.test", "member", owner, expiry);
    invitation.team_id = Some(format!("{},{},{}-near", team.id, remaining.id, team.id));
    let invitation = store.create_invitation(invitation).await?;
    let mut competing =
        CreateInvitation::new(&org.id, "offered@example.test", "member", owner, expiry);
    competing.team_id = Some(team.id.clone());
    let competing = store.create_invitation(competing).await?;
    let (accepted, declined) = tokio::join!(
        store.update_invitation_status_if_status(
            &competing.id,
            InvitationStatus::Pending,
            InvitationStatus::Accepted
        ),
        store.update_invitation_status_if_status(
            &competing.id,
            InvitationStatus::Pending,
            InvitationStatus::Rejected
        ),
    );
    let transitions = [accepted?, declined?].into_iter().flatten().count();
    let pending = store
        .pending_invitation_page(&org.id, Some("EXPIRED@EXAMPLE.TEST"))
        .await?
        .len();
    let live = store
        .get_pending_invitation(&org.id, "EXPIRED@EXAMPLE.TEST")
        .await?
        .is_some();
    assert!(
        !store
            .delete_team("00000000-0000-4000-8000-000000000000", &team.id)
            .await?
    );
    assert!(store.delete_team(&org.id, &team.id).await?);
    let after = store
        .get_invitation_by_id(&invitation.id)
        .await?
        .ok_or_else(|| AuthError::internal("Missing invitation"))?;
    assert_eq!(
        after.team_id,
        Some(format!("{},{}-near", remaining.id, team.id))
    );
    assert_eq!(
        store
            .get_invitation_by_id(&competing.id)
            .await?
            .and_then(|row| row.team_id),
        Some(team.id)
    );

    let assigned = store
        .add_team_member(&remaining.id, &alternate.id, Some(1.0))
        .await?;
    assert!(matches!(assigned, AddTeamMemberResult::Added(_)));
    store.delete_user(&alternate.id).await?;
    assert_eq!(
        store
            .get_team(Some(&org.id), &remaining.id)
            .await?
            .map(|team| team.member_count),
        Some(0)
    );

    let metadata = org
        .metadata
        .as_ref()
        .map(|value| value.to_json_value())
        .transpose()?;
    let observed = json!({
        "metadata": metadata,
        "patchNull": updated.metadata == Some(JsValue::Null),
        "members": members.into_iter().map(|record| record.role).collect::<Vec<_>>(),
        "total": total,
        "role": role.permission.as_str(),
        "seats": seats,
        "repeated": repeated,
        "released": released,
        "countAfterRelease": room.member_count,
        "transitions": transitions,
        "expiredIncludedInPage": pending == 1,
        "expiredFound": live,
    });
    store.delete_organization(&org.id).await?;
    assert!(store.list_organization_members(&org.id).await?.is_empty());
    assert!(
        store
            .list_organization_invitations(&org.id)
            .await?
            .is_empty()
    );
    assert!(store.list_teams(&org.id).await?.is_empty());
    assert!(store.list_organization_roles(&org.id).await?.is_empty());
    Ok(observed)
}

async fn prepare_legacy_team(
    database: &MssqlDatabase,
    org: &str,
    members: [&str; 2],
) -> AuthResult<()> {
    let mut connection = database.connect().await?;
    execute(&mut connection, r#"
        CREATE TABLE [team] (
            [id] varchar(36) NOT NULL PRIMARY KEY, [name] varchar(8000) NOT NULL,
            [organizationId] varchar(36) NOT NULL REFERENCES [organization] ([id]) ON DELETE CASCADE,
            [createdAt] datetime2(3) NOT NULL, [updatedAt] datetime2(3)
        );
        CREATE TABLE [teamMember] (
            [id] varchar(36) NOT NULL PRIMARY KEY,
            [teamId] varchar(36) NOT NULL REFERENCES [team] ([id]) ON DELETE CASCADE,
            [userId] varchar(36) NOT NULL REFERENCES [user] ([id]) ON DELETE CASCADE,
            [createdAt] datetime2(3)
        );
    "#).await?;
    let team = MssqlRelation {
        table: "team",
        schema: None,
        id: "id",
    };
    _ = team
        .insert(
            &mut connection,
            &[
                ("id", &"legacy-team"),
                ("name", &"Legacy"),
                ("organizationId", &org),
                ("createdAt", &"2024-01-01T00:00:00.000Z"),
            ],
        )
        .await?;
    let membership = MssqlRelation {
        table: "teamMember",
        ..team
    };
    for (id, user) in ["legacy-one", "legacy-two"].into_iter().zip(members) {
        _ = membership
            .insert(
                &mut connection,
                &[("id", &id), ("teamId", &"legacy-team"), ("userId", &user)],
            )
            .await?;
    }
    Ok(())
}

async fn exercise_plugin_records(
    store: &MssqlStore,
    owner: &str,
    expiry: chrono::DateTime<chrono::Utc>,
) -> Result<(), Box<dyn std::error::Error>> {
    let passkey = store
        .create_passkey(CreatePasskey {
            user_id: owner.into(),
            name: JsValue::Null,
            credential_id: "fixture-credential".into(),
            public_key: "fixture-public".into(),
            counter: 1,
            device_type: "singleDevice".into(),
            backed_up: false,
            transports: JsValue::String("internal".into()),
            created_at: JsValue::Date(chrono::Utc::now()),
            aaguid: JsValue::Null,
        })
        .await?;
    assert!(passkey.name.is_null());
    let updated = store
        .update_passkey_authentication(
            &passkey.id,
            UpdatePasskeyAuthentication {
                counter: 2,
                backed_up: true,
                device_type: "multiDevice".into(),
            },
        )
        .await?
        .ok_or("missing updated passkey")?;
    assert_eq!((updated.counter, updated.backed_up), (2, true));
    let selected = store
        .get_passkey_by_credential_id("fixture-credential")
        .await?
        .ok_or("missing passkey credential")?;
    assert_eq!(selected.user_id, owner);

    let factor = store
        .create_two_factor(CreateTwoFactor {
            user_id: owner.into(),
            secret: "fixture-secret".into(),
            backup_codes: "backup".into(),
            ..Default::default()
        })
        .await?;
    let (left, right) = tokio::join!(
        store.increment_two_factor_failure(&factor.id),
        store.increment_two_factor_failure(&factor.id),
    );
    let counts = [
        left?.and_then(|row| row.failed_verification_count),
        right?.and_then(|row| row.failed_verification_count),
    ];
    assert!(counts.contains(&Some(1.0)) && counts.contains(&Some(2.0)));
    assert!(
        store
            .set_two_factor_lock_if_count_at_least(&factor.id, 2.0, expiry)
            .await?
            .is_some()
    );
    assert!(
        store
            .clear_expired_two_factor_lock(&factor.id, chrono::Utc::now())
            .await?
            .is_none()
    );
    let clear = store
        .clear_expired_two_factor_lock(&factor.id, expiry)
        .await?
        .ok_or("missing unlocked factor")?;
    assert_eq!(
        (clear.failed_verification_count, clear.locked_until),
        (Some(0.0), None)
    );
    let (left, right) = tokio::join!(
        store.compare_and_swap_two_factor_backup_codes(&factor.id, "backup", "winner-a"),
        store.compare_and_swap_two_factor_backup_codes(&factor.id, "backup", "winner-b"),
    );
    assert_ne!(left?, right?);

    let mut connection = store.database().connect().await?;
    execute(
        &mut connection,
        "ALTER TABLE [deviceCode] ADD [tenant] varchar(255) NULL",
    )
    .await?;
    let device = store
        .create_device_code_with_fields(
            CreateDeviceCode {
                device_code: "fixture-device".into(),
                user_code: "FIXTURE".into(),
                user_id: None,
                expires_at: expiry,
                status: "pending".into(),
                last_polled_at: None,
                polling_interval: Some(5),
                client_id: None,
                scope: None,
            },
            [("tenant".to_owned(), json!("fixture"))]
                .into_iter()
                .collect(),
        )
        .await?;
    let (left, right) = tokio::join!(
        store.claim_device_code(&device.id, "owner-a"),
        store.claim_device_code(&device.id, "owner-b"),
    );
    assert_ne!(left?, right?);
    assert!(
        store
            .update_device_code_if_status(
                &device.id,
                "pending",
                UpdateDeviceCode {
                    status: Some("approved".into()),
                    ..Default::default()
                }
            )
            .await?
    );
    assert_eq!(
        store.device_code_fields(&device.id).await?.get("tenant"),
        Some(&json!("fixture"))
    );
    assert!(
        store
            .consume_device_code(
                &device.id,
                "approved",
                &[("tenant".to_owned(), json!("wrong"))]
                    .into_iter()
                    .collect()
            )
            .await?
            .is_none()
    );
    let ownership = [("tenant".to_owned(), json!("fixture"))]
        .into_iter()
        .collect();
    let (left, right) = tokio::join!(
        store.consume_device_code(&device.id, "approved", &ownership),
        store.consume_device_code(&device.id, "approved", &ownership),
    );
    assert_ne!(left?.is_some(), right?.is_some());

    let wallet_owner = store
        .create_user(CreateUser {
            email: Some("wallet-owner@example.test".into()),
            name: Some("Wallet fixture".into()),
            ..Default::default()
        })
        .await?;
    let address = "0x0000000000000000000000000000000000000001";
    let first = store
        .create_wallet_address(CreateWalletAddress::new(&wallet_owner.id, address, 1.0))
        .await?;
    let second = store
        .create_wallet_address(CreateWalletAddress::new(&wallet_owner.id, address, 137.0))
        .await?;
    let selected = store
        .get_wallet_address(address, Some(137.0))
        .await?
        .ok_or("missing chain-specific wallet")?;
    assert_eq!(selected.id, second.id);
    assert_ne!(first.id, second.id);
    store.delete_user(&wallet_owner.id).await?;
    assert!(store.get_wallet_address(address, None).await?.is_none());

    store
        .link_stripe_customer(owner, false, "local-customer")
        .await?;
    assert_eq!(
        store.stripe_customer_id(owner, false).await?.as_deref(),
        Some("local-customer")
    );
    let subscription = store
        .create_subscription(None, owner, "pro", "local-customer", json!(1))
        .await?;
    assert_eq!(store.list_active_subscriptions(owner, 5).await?.len(), 0);
    let updated = store
        .update_subscription_returning(
            &subscription.id,
            [
                ("status".into(), json!("trialing")),
                ("stripeSubscriptionId".into(), json!("local-subscription")),
                ("cancelAtPeriodEnd".into(), json!(true)),
                ("trialEnd".into(), json!(expiry.to_rfc3339())),
            ]
            .into_iter()
            .collect(),
        )
        .await?
        .ok_or("missing Stripe subscription postimage")?;
    assert_eq!(updated.status, "trialing");
    assert_eq!(updated.fields["stripeSubscriptionId"], "local-subscription");
    let reloaded = store
        .find_subscription(StripeSubscriptionLookup::StripeId("local-subscription"))
        .await?
        .ok_or("missing trial subscription")?;
    assert!(reloaded.active() && reloaded.pending_cancel());
    assert!(store.has_trialed(owner).await?);
    assert_eq!(store.list_active_subscriptions(owner, 5).await?.len(), 1);
    Ok(())
}

async fn exercise_jwks(
    store: &MssqlStore,
    expiry: chrono::DateTime<chrono::Utc>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let key_id = store
        .transaction_boxed(Box::new(move |tx| {
            Box::pin(async move {
                let key = tx
                    .create_jwk(CreateJwk {
                        id: None,
                        public_key: "rust-public".into(),
                        private_key: "rust-private".into(),
                        created_at: chrono::Utc::now(),
                        expires_at: Some(expiry),
                        alg: Some("EdDSA".into()),
                        crv: Some("Ed25519".into()),
                    })
                    .await?;
                assert!(tx.get_jwk_by_id(&key.id).await?.is_some());
                Ok(Box::new(key.id) as BoxedTransactionValue)
            })
        }))
        .await?
        .downcast::<String>()
        .map_err(|_| "invalid key ID")?;
    let key = store
        .get_jwk_by_id(&key_id)
        .await?
        .ok_or("missing committed key")?;
    Ok(json!({
        "matched": key.public_key == "rust-public" && key.private_key == "rust-private",
        "algorithm": key.alg,
        "curve": key.crv,
        "expiryRoundTrips": key.expires_at.is_some_and(|date| date.timestamp_millis() == expiry.timestamp_millis()),
    }))
}

#[derive(Default)]
struct Publication(AtomicBool);

#[async_trait::async_trait]
impl SessionPublication for Publication {
    async fn publish(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn exercise_typed_transaction(store: &MssqlStore) -> AuthResult<()> {
    let publication = Arc::new(Publication::default());
    for (email, commit) in [
        ("rolled-back@example.test", false),
        ("committed@example.test", true),
    ] {
        let staged = publication.clone();
        let result = store
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let user = tx
                        .create_user(CreateUser {
                            name: Some("Transaction fixture".into()),
                            email: Some(email.into()),
                            ..Default::default()
                        })
                        .await?;
                    assert!(tx.get_user_by_id(&user.id).await?.is_some());
                    let session = tx
                        .create_session(CreateSession {
                            additional_fields: Default::default(),
                            token: Some(email.into()),
                            user_id: user.id,
                            expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
                            ip_address: None,
                            user_agent: None,
                            impersonated_by: None,
                            active_organization_id: None,
                            active_team_id: None,
                        })
                        .await?;
                    tx.queue_session_publication(&session.id, staged.clone())
                        .await?;
                    assert!(!staged.0.load(Ordering::SeqCst));
                    if commit {
                        Ok(Box::new(()) as BoxedTransactionValue)
                    } else {
                        Err(AuthError::internal("rollback typed transaction"))
                    }
                })
            }))
            .await;
        if commit {
            _ = result?;
        } else {
            let error = result
                .err()
                .ok_or_else(|| AuthError::internal("SQL Server committed a rejected callback"))?;
            assert!(error.to_string().contains("rollback typed transaction"));
        }
        assert_eq!(
            store.get_user_by_email(&email.into()).await?.is_some(),
            commit
        );
        assert_eq!(store.get_session(email).await?.is_some(), commit);
        assert_eq!(publication.0.load(Ordering::SeqCst), commit);
    }
    Ok(())
}

fn core_field_fixture(upgrade: bool) -> AuthConfig {
    use alibi::field_policy::FieldConfig;

    let mut config = AuthConfig::new("local-sql-server-parity-secret-for-verification")
        .base_url("http://fixture.example.test");
    config.advanced.database.generate_id = Some(alibi::config::DatabaseIdStrategy::Uuid);
    _ = config.user.additional_fields.insert(
        "enabled".into(),
        FieldConfig::new(json!({"type": "boolean"}))
            .field_name("fixture enabled")
            .default_value(JsValue::Bool(true))
            .transform_output(|raw| async move {
                match raw {
                    Some(JsValue::Number(0.0)) => Ok(Some(JsValue::Number(2.0))),
                    Some(JsValue::Number(1.0)) | Some(JsValue::Null) | None => Ok(raw),
                    _ => Err(AuthError::internal(
                        "Expected a native SQL Server boolean cell",
                    )),
                }
            }),
    );
    if upgrade {
        let mut note = FieldConfig::new(json!({"type": "string"}))
            .field_name("fixture_note")
            .default_value(JsValue::String("owner's note".into()));
        note.required = true;
        _ = config.user.additional_fields.insert("note".into(), note);
    }
    _ = config.session.additional_fields.insert(
        "tags".into(),
        FieldConfig::new(json!({"type": "string[]"}))
            .field_name("fixture_tags")
            .default_value(JsValue::from(json!(["browser"])))
            .transform_output(|raw| async move {
                assert!(matches!(raw, Some(JsValue::String(_))));
                Ok(raw)
            }),
    );
    _ = config.session.additional_fields.insert(
        "markedAt".into(),
        FieldConfig::new(json!({"type": "date"}))
            .field_name("fixture_marked_at")
            .default_callback(|| {
                JsValue::Date(
                    "2026-02-03T04:05:06.789Z"
                        .parse()
                        .expect("fixed fixture date"),
                )
            }),
    );
    _ = config.account.additional_fields.insert(
        "settings".into(),
        FieldConfig::new(json!({"type": "json"}))
            .field_name("fixture_settings")
            .default_value(JsValue::from(json!({"region":"west"}))),
    );
    config
}

async fn core_fixture_layout(database: &MssqlDatabase) -> AuthResult<Value> {
    let schema = database.default_schema().await?;
    let tables = database.tables(false).await?;
    let mut layout = serde_json::Map::new();
    for model in ["user", "session", "account"] {
        let table = tables
            .iter()
            .find(|table| table.name == model && table.schema.as_deref() == Some(schema.as_str()))
            .ok_or_else(|| AuthError::internal("Expected the configured core relation"))?;
        let mut columns = serde_json::Map::new();
        for column in &table.columns {
            if column.name.starts_with("fixture") {
                _ = columns.insert(
                    column.name.clone(),
                    json!([
                        column.data_type,
                        column.is_nullable,
                        column.has_default_value
                    ]),
                );
            }
        }
        _ = layout.insert(model.into(), Value::Object(columns));
    }
    Ok(Value::Object(layout))
}

async fn exercise_configured_core(
    database: &MssqlDatabase,
    previous_user: &str,
    fresh: Value,
) -> AuthResult<Value> {
    let config = core_field_fixture(true);
    let mut unsafe_config = config.clone();
    let mut without_default = alibi::field_policy::FieldConfig::new(json!({"type": "string"}));
    without_default.required = true;
    _ = unsafe_config
        .user
        .additional_fields
        .insert("cannotBackfill".into(), without_default);
    let unsafe_store = MssqlStore::new(unsafe_config, database.clone());
    let rejected = unsafe_store.migrate_core().await.unwrap_err();
    assert!(rejected.to_string().contains("cannotBackfill"));
    assert_eq!(core_fixture_layout(database).await?, fresh);

    let store = MssqlStore::new(config.clone(), database.clone());
    assert!(store.check_schema().await.is_err());
    store.migrate_core().await?;
    store.migrate_core().await?;
    store.check_schema().await?;
    let upgraded = core_fixture_layout(database).await?;
    execute(
        &mut database.connect().await?,
        "ALTER TABLE [user] ADD [enabled] smallint NULL DEFAULT 0",
    )
    .await?;
    let auth = Alibi::<MssqlSchema>::new(config)
        .store(store)
        .build()
        .await?;
    let prior = auth
        .store()
        .get_user_by_id_record(previous_user)
        .await?
        .ok_or_else(|| AuthError::internal("Expected the retained user"))?;
    let old_output = prior.raw_snapshot().to_field_output()?;

    let created = auth
        .store()
        .create_user_record(
            CreateUser::new()
                .with_name("Configured fields")
                .with_email("core-fields@example.test"),
        )
        .await?;
    let user_id = created.stored().id.clone();
    let created_output = created.raw_snapshot().to_field_output()?;
    let mut update = UpdateUser::default();
    _ = update
        .additional_fields
        .insert("enabled".into(), JsValue::Bool(false));
    let updated = auth.store().update_user_record(&user_id, update).await?;
    let updated_output = updated.raw_snapshot().to_field_output()?;
    let session = auth
        .store()
        .create_session_record(CreateSession {
            token: Some("core-fields-session".into()),
            user_id: user_id.clone(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            ip_address: None,
            user_agent: None,
            impersonated_by: None,
            active_organization_id: None,
            active_team_id: None,
            additional_fields: Default::default(),
        })
        .await?;
    let session_output = session.raw_snapshot().to_field_output()?;
    let account = auth
        .store()
        .create_account_record(CreateAccount {
            user_id,
            account_id: "core-fields-account".into(),
            provider_id: "fixture".into(),
            access_token: None,
            refresh_token: None,
            id_token: None,
            access_token_expires_at: None,
            refresh_token_expires_at: None,
            scope: None,
            password: None,
            additional_fields: Default::default(),
        })
        .await?;
    let account_output = account.raw_snapshot().to_field_output()?;
    Ok(json!({
        "fresh": fresh,
        "upgraded": upgraded,
        "backfilled": old_output.get("note"),
        "enabled": created_output.get("enabled"),
        "disabled": updated_output.get("enabled"),
        "newNote": created_output.get("note"),
        "tags": session_output.get("tags"),
        "markedAt": session_output.get("markedAt"),
        "settings": account_output.get("settings"),
        "unsafeRejected": true,
    }))
}

async fn exercise_users(store: &MssqlStore) -> AuthResult<(String, Value)> {
    let owner = store
        .create_user(CreateUser {
            name: Some("SQL Server fixture".into()),
            email: Some("RUST-SQL-SERVER@EXAMPLE.TEST".into()),
            email_verified: Some(false),
            ..Default::default()
        })
        .await?;
    let renamed = store
        .update_user(
            &owner.id,
            UpdateUser {
                name: Some("Renamed fixture".into()),
                ..Default::default()
            },
        )
        .await?;
    let (listed, total) = store
        .list_users(ListUsersParams {
            filter_field: Some("email".into()),
            filter_value: owner.email.as_deref().map(Into::into),
            sort_by: Some("name".into()),
            limit: Some(1),
            offset: Some(0),
            ..Default::default()
        })
        .await?;
    let observed = json!({
        "normalized": owner.email.as_deref() == Some("rust-sql-server@example.test"),
        "renamed": renamed.name,
        "verified": renamed.email_verified,
        "listed": listed.len(),
        "total": total,
    });
    Ok((owner.id, observed))
}

async fn exercise_sessions(
    store: &MssqlStore,
    owner: &str,
    expiry: chrono::DateTime<chrono::Utc>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let input = CreateSession {
        additional_fields: Default::default(),
        token: Some("rust-session".into()),
        user_id: owner.into(),
        expires_at: expiry,
        ip_address: Some("203.0.113.17".into()),
        user_agent: None,
        impersonated_by: None,
        active_organization_id: None,
        active_team_id: None,
    };
    let staged = store
        .prepare_secondary_session_creation(input.clone(), false)
        .await?;
    assert!(store.get_session(&staged.token).await?.is_none());
    let session = store.create_session(input).await?;
    let refreshed_expiry = expiry + chrono::Duration::minutes(1);
    let refreshed = store
        .refresh_session(&session.token, refreshed_expiry)
        .await?
        .ok_or("missing refreshed session")?;
    let found = store
        .get_session_by_id(&session.id)
        .await?
        .ok_or("missing session by ID")?;
    let listed = store
        .find_user_sessions(owner, Some(chrono::Utc::now()), 2)
        .await?;
    let (left, right) = tokio::join!(
        store.end_session_preserving(&session.token),
        store.end_session_preserving(&session.token),
    );
    assert_ne!(left?, right?);
    assert!(store.get_session(&session.token).await?.is_some());
    store.delete_session(&session.token).await?;
    Ok(json!({
        "ipAddress": found.ip_address,
        "ownerLinked": found.user_id == owner,
        "refreshed": refreshed.expires_at.timestamp_millis() == refreshed_expiry.timestamp_millis(),
        "listed": listed.len(),
        "deleted": store.get_session(&session.token).await?.is_none(),
    }))
}

async fn exercise_accounts(
    store: &MssqlStore,
    owner: &str,
    expiry: chrono::DateTime<chrono::Utc>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let credential = CreateAccount {
        additional_fields: Default::default(),
        user_id: owner.to_owned(),
        account_id: owner.into(),
        provider_id: "credential".into(),
        access_token: None,
        refresh_token: None,
        id_token: None,
        access_token_expires_at: None,
        refresh_token_expires_at: None,
        scope: None,
        password: Some("fixture-password-hash".into()),
    };
    store.create_account(credential).await?;
    let oauth = CreateAccount {
        additional_fields: Default::default(),
        user_id: owner.to_owned(),
        account_id: "subject".into(),
        provider_id: "fixture".into(),
        access_token: Some("first".into()),
        refresh_token: Some("refresh".into()),
        id_token: None,
        access_token_expires_at: Some(expiry),
        refresh_token_expires_at: None,
        scope: None,
        password: None,
    };
    let account = store.create_account(oauth.clone()).await?;
    let updated = store
        .update_account(
            &account.id(),
            UpdateAccount {
                provider_token_nulls: [true, false, false],
                ..Default::default()
            },
        )
        .await?;
    let linked = store
        .get_account("fixture", &oauth.account_id)
        .await?
        .ok_or("missing linked account")?;
    let credential = store
        .get_credential_account_record(&owner)
        .await?
        .ok_or("missing credential")?;
    store.create_account(oauth.clone()).await?;
    let duplicate = store
        .get_account("fixture", &oauth.account_id)
        .await
        .unwrap_err();
    assert_eq!(
        store.provider_token_text(&json!(true)).await?.as_deref(),
        Some("1")
    );
    Ok(json!({
        "cleared": updated.access_token().is_none(),
        "refreshToken": updated.refresh_token(),
        "expiryRoundTrips": linked.access_token_expires_at().is_some_and(|date| date.timestamp_millis() == expiry.timestamp_millis()),
        "credentialLinked": credential.stored().account_id() == owner,
        "duplicateRejected": matches!(duplicate, AuthError::Database(DatabaseError::AmbiguousAccount { .. })),
        "owned": store.get_user_accounts(&owner).await?.len(),
    }))
}
