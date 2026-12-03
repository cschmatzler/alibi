use alibi::d1::{D1Binding, D1Introspector, D1Result, D1Statement};
use alibi::store::schema_validation::ExpectedTable;
use alibi::{AuthError, AuthResult};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::Mutex,
};

#[cfg(feature = "sqlx-d1")]
#[path = "d1_adapter/api_key.rs"]
mod api_key;

#[cfg(feature = "sqlx-d1")]
#[path = "d1_adapter/organization.rs"]
mod organization;

struct Binding {
    child: Child,
    pipe: Mutex<Pipe>,
}

struct Pipe {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Binding {
    fn start() -> std::io::Result<Self> {
        let mut child = Command::new("node")
            .arg("binding.mjs")
            .current_dir(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/compat/fixtures/d1-host"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let pipe = Pipe {
            input: child
                .stdin
                .take()
                .ok_or_else(|| std::io::Error::other("missing D1 input"))?,
            output: BufReader::new(
                child
                    .stdout
                    .take()
                    .ok_or_else(|| std::io::Error::other("missing D1 output"))?,
            ),
        };
        Ok(Self {
            child,
            pipe: Mutex::new(pipe),
        })
    }

    async fn request<T: DeserializeOwned>(&self, request: Value) -> AuthResult<T> {
        let mut request = serde_json::to_vec(&request)?;
        request.push(b'\n');
        let mut pipe = self.pipe.lock().await;
        pipe.input.write_all(&request).await.map_err(io_error)?;
        let mut line = String::new();
        if pipe.output.read_line(&mut line).await.map_err(io_error)? == 0 {
            return Err(AuthError::internal("The D1 host exited"));
        }
        let response: Value = serde_json::from_str(&line)?;
        if let Some(message) = response.get("error").and_then(Value::as_str) {
            return Err(alibi::d1::sql_error(message));
        }
        Ok(serde_json::from_value(
            response.get("output").cloned().unwrap_or(Value::Null),
        )?)
    }

    async fn finish(self) -> std::io::Result<()> {
        drop(self.pipe);
        let mut child = self.child;
        let status = child.wait().await?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "D1 host exited with {status}"
            )));
        }
        Ok(())
    }
}

fn io_error(error: std::io::Error) -> AuthError {
    AuthError::internal(error.to_string())
}

#[async_trait]
impl D1Binding for Binding {
    async fn query(&self, statement: D1Statement) -> AuthResult<D1Result> {
        self.request(json!({ "operation": "query", "statements": [statement] }))
            .await
    }

    async fn batch(&self, statements: Vec<D1Statement>) -> AuthResult<Vec<D1Result>> {
        self.request(json!({ "operation": "batch", "statements": statements }))
            .await
    }
}

#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_batched_introspection_matches_the_published_adapter()
-> Result<(), Box<dyn std::error::Error>> {
    let binding = Binding::start()?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        binding.batch([
            "CREATE TABLE account (id INTEGER PRIMARY KEY, label TEXT NOT NULL, flag INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE domain (id INTEGER PRIMARY KEY, name TEXT NOT NULL) WITHOUT ROWID",
            "CREATE TABLE pair (a INTEGER, b INTEGER, PRIMARY KEY (a, b))",
            "CREATE VIEW visible AS SELECT label FROM account",
            "CREATE UNIQUE INDEX account_label ON account (label) WHERE flag = 1",
            "CREATE INDEX \"label's case\" ON account (lower(label))",
            "CREATE TABLE kysely_migration (name TEXT)",
        ].map(D1Statement::new).to_vec()).await?;
        let insert = binding.query(D1Statement::new("INSERT INTO account (label) VALUES (?)")
            .bind([json!("example")])).await?;
        assert_eq!(insert.meta.changes, Some(1));
        assert_eq!(insert.meta.last_row_id, Some(1));
        let tables = ["account".to_owned(), "domain".to_owned(), "pair".to_owned()];
        let observed = D1Introspector::new(&binding);
        let reference: Value = binding.request(json!({ "operation": "reference", "tables": tables })).await?;
        assert_eq!(reference["databaseType"], "sqlite");
        assert_eq!(reference["transaction"], false);
        assert_eq!(serde_json::to_value(observed.tables(false).await?)?, reference["tables"]);
        assert_eq!(serde_json::to_value(observed.indexes(&tables).await?)?, reference["indexes"]);
        assert!(observed.tables(true).await?.iter().any(|table| table.name == "kysely_migration"));
        observed.check_schema(vec![ExpectedTable { name: "account".into(), columns: vec!["label".into()] }]).await?;
        let mismatch = observed.check_schema(vec![ExpectedTable {
            name: "account".into(), columns: vec!["missing".into()],
        }]).await.unwrap_err();
        let message = mismatch.to_string();
        assert!(message.contains("account.missing"));
        assert!(message.contains("account.label"));
        Ok(())
    }.await;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(feature = "sqlx-d1")]
#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_auth_store_matches_the_pinned_credential_flow()
-> Result<(), Box<dyn std::error::Error>> {
    use alibi::plugins::EmailPasswordPlugin;
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    use alibi::store::{MemoryCacheAdapter, SchemaMigrator, TransactionStore, VerificationStore};
    use alibi::{Alibi, AuthConfig, AuthRequest, AuthVerification, HttpMethod};
    use std::{collections::HashMap, sync::Arc};

    const BASE_URL: &str = "http://fixture.example.test";
    let binding = Arc::new(Binding::start()?);
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let config = AuthConfig::new("local-d1-parity-signing-secret-for-both-runtimes").base_url(BASE_URL);
        let mut cached = config.clone();
        cached.verification.secondary_storage = Some(Arc::new(MemoryCacheAdapter::new()));
        let cache_only = SqlxStore::<BundledSchema>::new(cached.clone(), pool.clone());
        cache_only.migrate().await?;
        cache_only.check_schema().await?;
        let verification_objects = || binding.query(D1Statement::new(
            "SELECT name FROM sqlite_master WHERE name IN ('verification', 'verification_identifier_idx') ORDER BY name",
        ));
        assert!(verification_objects().await?.results.is_empty());

        cached.verification.store_in_database = true;
        let mixed = SqlxStore::<BundledSchema>::new(cached, pool.clone());
        mixed.migrate().await?;
        mixed.check_schema().await?;
        assert_eq!(
            serde_json::to_value(verification_objects().await?.results)?,
            json!([{"name":"verification"}, {"name":"verification_identifier_idx"}])
        );

        let store = Arc::new(SqlxStore::<BundledSchema>::new(config.clone(), pool.clone()));
        store.migrate().await?;
        store.check_schema().await?;
        assert!(!store.supports_native_transactions());
        let auth = Alibi::<BundledSchema>::new(config)
            .store_arc(store.clone())
            .plugin(EmailPasswordPlugin::new())
            .build().await?;
        let call = async |method, path: &str, body: Option<Vec<u8>>, cookie: Option<&str>| {
            let mut headers = HashMap::from([("origin".to_owned(), BASE_URL.to_owned())]);
            if body.is_some() {
                _ = headers.insert("content-type".into(), "application/json".into());
            }
            if let Some(cookie) = cookie {
                _ = headers.insert("cookie".into(), cookie.to_owned());
            }
            let url = url::Url::parse(&format!("{BASE_URL}{path}"))
                .map_err(|error| AuthError::internal(error.to_string()))?;
            auth.handle_request(AuthRequest::from_parts(method, path.to_owned(), headers, body, HashMap::new())
                .with_url(url)).await
        };
        let signup = call(HttpMethod::Post, "/api/auth/sign-up/email",
            Some(serde_json::to_vec(&json!({
                "email": "worker@example.test", "name": "D1 User", "password": "local-password-12345"
            }))?), None).await?;
        assert_eq!(signup.status, 200);
        let created: Value = serde_json::from_slice(&signup.body)?;
        let cookie = signup.headers.get_all("set-cookie")
            .find(|entry| entry.starts_with("better-auth.session_token="))
            .and_then(|line| line.split(';').next()).ok_or("missing session cookie")?;
        let session = call(HttpMethod::Get, "/api/auth/get-session", None, Some(cookie)).await?;
        let authenticated: Value = serde_json::from_slice(&session.body)?;
        let signout = call(HttpMethod::Post, "/api/auth/sign-out", None, Some(cookie)).await?;
        let after = call(HttpMethod::Get, "/api/auth/get-session", None, Some(cookie)).await?;
        let rows = binding.query(D1Statement::new(r#"SELECT "userId", "providerId" FROM "account""#)).await?.results;
        let account = rows.first().ok_or("missing credential account")?;
        let actual = json!({
            "signup": signup.status,
            "session": session.status,
            "signout": signout.status,
            "name": created["user"]["name"],
            "email": authenticated["user"]["email"],
            "tokenMatches": authenticated["session"]["token"].is_string() && authenticated["session"]["token"] == created["token"],
            "dateUsesUtcMilliseconds": authenticated["session"]["createdAt"].as_str().is_some_and(|date| {
                date.len() == 24 && date.as_bytes().get(19) == Some(&b'.') && date.ends_with('Z')
            }),
            "accountLinked": account.get("userId") == Some(&created["user"]["id"]) && account.get("providerId") == Some(&json!("credential")),
            "signedOut": serde_json::from_slice::<Value>(&after.body)?.is_null(),
        });
        let expected: Value = binding.request(json!({ "operation": "auth-reference" })).await?;
        assert_eq!(actual, expected);

        binding.batch(["earlier", "latest"].into_iter().zip([1, 2]).map(|(value, day)| {
            D1Statement::new(r#"INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt") VALUES (?, ?, ?, ?, ?, ?)"#)
                .bind([json!(value), json!("one-token"), json!(value), json!("2099-01-01T00:00:00.000Z"),
                    json!(format!("2026-01-0{day}T00:00:00.000Z")), json!(format!("2026-01-0{day}T00:00:00.000Z"))])
        }).collect()).await?;
        let (one, two) = tokio::join!(
            store.consume_verification_by_identifier("one-token"),
            store.consume_verification_by_identifier("one-token"),
        );
        let winners: Vec<_> = [one?, two?].into_iter().flatten().collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].value(), "latest");
        assert!(store.get_latest_verification_by_identifier("one-token").await?.is_none());
        pool.close().await;
        Ok(())
    }.await;
    let binding = Arc::try_unwrap(binding)
        .map_err(|_| AuthError::internal("D1 store still holds the fixture"))?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(feature = "sqlx-d1")]
#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_guards_combined_usage_and_batches_stripe_schema()
-> Result<(), Box<dyn std::error::Error>> {
    use alibi::AuthConfig;
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    use alibi::store::{ApiKeyStore, ConsumeApiKeyResult, SchemaMigrator, StripeSubscriptionStore};
    use std::sync::Arc;

    let binding = Arc::new(Binding::start()?);
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let store = SqlxStore::<BundledSchema>::new(
            AuthConfig::new("local-d1-parity-signing-secret-for-both-runtimes"),
            pool.clone(),
        );
        store.migrate().await?;
        store.migrate_stripe_customer_columns(true).await?;
        store.migrate_stripe_customer_columns(true).await?;
        let subscription = binding
            .query(D1Statement::new(
                "SELECT name FROM sqlite_schema WHERE name = 'subscription'",
            ))
            .await?;
        assert!(subscription.results.is_empty());
        let (first, second) = tokio::join!(store.migrate_stripe(true), store.migrate_stripe(true));
        first?;
        second?;
        let introspector = D1Introspector::new(binding.as_ref());
        introspector
            .check_schema(vec![
                ExpectedTable {
                    name: "user".into(),
                    columns: [
                        "id",
                        "name",
                        "email",
                        "emailVerified",
                        "createdAt",
                        "updatedAt",
                        "stripeCustomerId",
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                },
                ExpectedTable {
                    name: "organization".into(),
                    columns: ["id", "name", "slug", "createdAt", "stripeCustomerId"]
                        .map(str::to_owned)
                        .to_vec(),
                },
                ExpectedTable {
                    name: "subscription".into(),
                    columns: ["id", "plan", "referenceId", "status", "stripeScheduleId"]
                        .map(str::to_owned)
                        .to_vec(),
                },
            ])
            .await?;
        let pending = store
            .create_subscription(None, "owner", "standard", "cus_d1", json!(1))
            .await?;
        let (first, second) = tokio::try_join!(
            store.update_subscription_returning(
                &pending.id,
                json!({"seats":5.5}).as_object().unwrap().clone(),
            ),
            store.update_subscription_returning(
                &pending.id,
                json!({"seats":7}).as_object().unwrap().clone(),
            ),
        )?;
        assert_eq!(first.unwrap().fields["seats"], 5.5);
        assert_eq!(second.unwrap().fields["seats"], 7.0);
        let mut mapped = AuthConfig::new("local-d1-mapped-stripe-customer-policy");
        _ = mapped.user.additional_fields.insert(
            "stripeCustomerId".into(),
            alibi::field_policy::FieldConfig::new(json!({"type":"string"}))
                .field_name("billing_customer"),
        );
        let mapped = SqlxStore::<BundledSchema>::new(mapped, pool.clone());
        mapped.migrate_stripe(false).await?;
        mapped.migrate_stripe(false).await?;
        let mapped_column = binding
            .query(D1Statement::new(
                "SELECT name FROM pragma_table_info('user') WHERE name = 'billing_customer'",
            ))
            .await?;
        assert_eq!(mapped_column.results.len(), 1);

        binding
            .query(D1Statement::new(
                r#"INSERT INTO "apikey"
            ("id", "configId", "key", "referenceId", "start", "createdAt", "updatedAt",
            "remaining", "rateLimitEnabled", "rateLimitTimeWindow", "rateLimitMax", "requestCount")
            VALUES ('one', 'default', 'hash', 'owner', CAST(X'61EDA080' AS TEXT),
            '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 2, 1, 60000, 1, 0)
        "#,
            ))
            .await?;
        let (first, second) = tokio::join!(
            store.consume_api_key_usage("one", true),
            store.consume_api_key_usage("one", true),
        );
        let results = [first?, second?];
        let allowed = results
            .iter()
            .find_map(|result| match result {
                ConsumeApiKeyResult::Allowed(key) => Some(key),
                _ => None,
            })
            .ok_or("both usages were denied")?;
        assert_eq!(
            allowed.start.as_ref().and_then(|start| start.as_str()),
            Some("a\u{fffd}\u{fffd}\u{fffd}")
        );
        assert!(
            results
                .iter()
                .any(|result| matches!(result, ConsumeApiKeyResult::RateLimited { .. }))
        );
        let final_key = store
            .get_api_key_by_id("one")
            .await?
            .ok_or("missing API key")?;
        assert_eq!(final_key.remaining, Some(0.0));
        assert_eq!(final_key.request_count, Some(1.0));
        assert_eq!(final_key.updated_at, allowed.updated_at);
        assert!(matches!(
            store.consume_api_key_usage("one", true).await?,
            ConsumeApiKeyResult::UsageExhausted
        ));
        pool.close().await;
        Ok(())
    }
    .await;
    let binding = Arc::try_unwrap(binding)
        .map_err(|_| AuthError::internal("D1 store still holds the fixture"))?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(feature = "sqlx-d1")]
#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_batches_team_admission_and_release() -> Result<(), Box<dyn std::error::Error>>
{
    use alibi::AuthConfig;
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    use alibi::store::{SchemaMigrator, TeamStore};
    use alibi::types::AddTeamMemberResult;
    use std::sync::Arc;

    let binding = Arc::new(Binding::start()?);
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let store = SqlxStore::<BundledSchema>::new(
            AuthConfig::new("local-d1-parity-signing-secret-for-both-runtimes"), pool.clone(),
        );
        store.migrate().await?;
        binding.batch([
            r#"INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt")
                VALUES ('u1', 'A', 'a@example.test', 0, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
                ('u2', 'B', 'b@example.test', 0, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')"#,
            r#"INSERT INTO "organization" ("id", "name", "slug", "createdAt")
                VALUES ('org', 'Example', 'example', '2026-01-01T00:00:00.000Z')"#,
            r#"INSERT INTO "team" ("id", "name", "memberCount", "organizationId", "createdAt")
                VALUES ('team', 'Example Team', 0, 'org', '2026-01-01T00:00:00.000Z')"#,
        ].map(D1Statement::new).to_vec()).await?;
        let (left, right) = tokio::join!(
            store.add_team_member("team", "u1", Some(1.0)),
            store.add_team_member("team", "u2", Some(1.0)),
        );
        let (winner, other) = match (left?, right?) {
            (AddTeamMemberResult::Added(member), AddTeamMemberResult::LimitReached) => (member, "u2"),
            (AddTeamMemberResult::LimitReached, AddTeamMemberResult::Added(member)) => (member, "u1"),
            pair => return Err(format!("One seat should have one winner, found {pair:?}").into()),
        };
        assert!(matches!(
            store.add_team_member("team", &winner.user_id, Some(1.0)).await?,
            AddTeamMemberResult::Existing(member) if member.id == winner.id
        ));
        assert_eq!(store.remove_team_member("team", &winner.user_id).await?, 1);
        assert!(matches!(
            store.add_team_member("team", other, Some(1.0)).await?,
            AddTeamMemberResult::Added(_)
        ));
        let rows = binding.query(D1Statement::new(r#"SELECT "memberCount" FROM "team""#)).await?.results;
        assert_eq!(rows.first().and_then(|row| row.get("memberCount")), Some(&json!(1)));
        pool.close().await;
        Ok(())
    }.await;
    let binding = Arc::try_unwrap(binding)
        .map_err(|_| AuthError::internal("D1 store still holds the fixture"))?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(feature = "sqlx-d1")]
#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_bundled_and_mapped_migrations_converge()
-> Result<(), Box<dyn std::error::Error>> {
    use alibi::AuthConfig;
    use alibi::config::{SsoProviderDatabaseConfig, TwoFactorDatabaseConfig};
    use alibi::field_policy::FieldConfig;
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    use alibi::store::SchemaMigrator;
    use std::sync::Arc;

    let binding = Arc::new(Binding::start()?);
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let mut config = AuthConfig::new("local-d1-parity-signing-secret-for-both-runtimes");
        config.advanced.database.two_factor = Some(TwoFactorDatabaseConfig {
            table_name: "factor_records".into(),
            columns: [("backup_codes".into(), "backup_values".into())].into(),
        });
        config.advanced.database.sso_provider = Some(SsoProviderDatabaseConfig {
            table_name: "provider_records".into(),
            columns: [("domain".into(), "provider_domain".into())].into(),
        });
        _ = config.advanced.database.sso_provider_fields.0.insert(
            "tenantHint".into(),
            FieldConfig::new(json!({"type": "string"})).field_name("tenant_hint"),
        );
        let first = SqlxStore::<BundledSchema>::new(config.clone(), pool.clone());
        let second = SqlxStore::<BundledSchema>::new(config, pool.clone());
        let (left, right) = tokio::join!(first.migrate(), second.migrate());
        left?;
        right?;
        let inspector = D1Introspector::new(binding.as_ref());
        let tables = inspector.tables(false).await?;
        assert!(
            tables
                .iter()
                .all(|table| !matches!(table.name.as_str(), "ssoProvider" | "twoFactor"))
        );
        inspector
            .check_schema(vec![
                ExpectedTable {
                    name: "factor_records".into(),
                    columns: ["id", "secret", "userId", "backup_values"]
                        .map(str::to_owned)
                        .to_vec(),
                },
                ExpectedTable {
                    name: "provider_records".into(),
                    columns: [
                        "id",
                        "issuer",
                        "userId",
                        "providerId",
                        "provider_domain",
                        "tenant_hint",
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                },
            ])
            .await?;
        pool.close().await;
        Ok(())
    }
    .await;
    let binding = Arc::try_unwrap(binding)
        .map_err(|_| AuthError::internal("D1 store still holds the fixture"))?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}
