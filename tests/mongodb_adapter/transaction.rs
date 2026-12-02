use super::disposable_database;
use alibi::mongodb::driver::{
    Client, Database,
    bson::{Uuid, doc},
    error::ErrorKind,
    options::ClientOptions,
};
use alibi::mongodb::{MongoAdapter, MongoError, MongoModel, MongoOptions, MongoPredicate};
use alibi::store::{BoxedTransactionValue, TransactionStore, UserStore};
use alibi::{AuthError, CreateUser, DatabaseError, UpdateUser};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const EMAIL: &str = "transaction@example.test";

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_FAILPOINT_URL for an isolated MongoDB replica set with test commands enabled"]
async fn mongodb_commit_recovery_matches_the_published_adapter() -> TestResult<()> {
    let url = std::env::var("ALIBI_MONGO_FAILPOINT_URL")?;
    let client = Client::with_uri_str(&url).await?;
    let admin = client.database("admin");
    let reference = disposable_database(&client);
    let candidate = disposable_database(&client);
    let app_name = format!("alibi-{}", Uuid::new().to_string().replace('-', ""));
    let reference_app = format!("alibi-{}", Uuid::new().to_string().replace('-', ""));
    let result: TestResult<_> = async {
        let output = tokio::process::Command::new("node")
            .arg("fixtures/mongodb-transaction-probe.mjs")
            .arg(reference.name())
            .arg(reference_app)
            .current_dir(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/compat/reference-server"
            ))
            .kill_on_drop(true)
            .output()
            .await?;
        if !output.status.success() {
            return Err(format!(
                "The published MongoDB transaction probe failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        let expected = serde_json::from_slice::<Value>(&output.stdout)?;
        let mut options = ClientOptions::parse(&url).await?;
        options.app_name = Some(app_name.clone());
        let workload = Client::with_options(options)?;
        let db = workload.database(candidate.name());
        let actual = observe(&admin, &db, &app_name).await?;
        Ok((actual, expected))
    }
    .await;
    let cleared = admin
        .run_command(doc! { "configureFailPoint": "failCommand", "mode": "off" })
        .await;
    let candidate_cleanup = candidate.drop().await;
    let reference_cleanup = reference.drop().await;
    let (actual, expected) = result?;
    _ = cleared?;
    candidate_cleanup?;
    reference_cleanup?;
    assert_eq!(actual["model"], expected);
    assert_eq!(
        actual["typed"]["terminalCommit"],
        expected["terminalCommit"]
    );
    assert_eq!(
        actual["typed"]["ambiguousCommit"],
        expected["ambiguousCommit"]
    );
    assert_eq!(
        expected["terminalCommit"],
        json!({ "attempts": 1, "error": 2, "stored": "Original", "unlocked": true })
    );
    assert_eq!(
        expected["ambiguousCommit"],
        json!({ "attempts": 1, "error": null, "stored": "Transactional", "unlocked": true })
    );
    assert_eq!(
        expected["transientWork"],
        json!({ "attempts": 2, "error": null, "stored": "Transactional", "unlocked": true })
    );
    Ok(())
}

async fn observe(admin: &Database, db: &Database, app_name: &str) -> TestResult<Value> {
    let adapter = MongoAdapter::new(
        db.clone(),
        MongoOptions::default(),
        MongoModel::auth_defaults(),
    )?;
    let user = adapter
        .create_user(CreateUser {
            name: Some("Original".into()),
            ..CreateUser::new().with_email(EMAIL)
        })
        .await?;
    let cases = [
        ("terminalCommit", "commitTransaction", 2, None),
        (
            "ambiguousCommit",
            "commitTransaction",
            2,
            Some("UnknownTransactionCommitResult"),
        ),
        (
            "transientWork",
            "findAndModify",
            112,
            Some("TransientTransactionError"),
        ),
    ];
    let mut observations = json!({ "model": {}, "typed": {} });
    for mode in ["model", "typed"] {
        for (case, command, error_code, label) in cases {
            if mode == "typed" && case == "transientWork" {
                continue;
            }
            _ = adapter
                .update_user(
                    &user.id,
                    UpdateUser {
                        name: Some("Original".into()),
                        ..UpdateUser::default()
                    },
                )
                .await?;
            _ = admin
                .run_command(doc! {
                    "configureFailPoint": "failCommand", "mode": { "times": 1 },
                    "data": {
                        "failCommands": [command], "appName": app_name, "errorCode": error_code,
                        "errorLabels": label.into_iter().collect::<Vec<_>>(),
                    },
                })
                .await?;

            let attempts = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&attempts);
            let error = if mode == "typed" {
                let id = user.id.clone();
                let result = adapter
                    .transaction_boxed(Box::new(move |tx| {
                        Box::pin(async move {
                            _ = counter.fetch_add(1, Ordering::Relaxed);
                            _ = tx
                                .update_user(
                                    &id,
                                    UpdateUser {
                                        name: Some("Transactional".into()),
                                        ..UpdateUser::default()
                                    },
                                )
                                .await?;
                            Ok(Box::new(()) as BoxedTransactionValue)
                        })
                    }))
                    .await;
                match result {
                    Ok(_) => None,
                    Err(AuthError::Database(DatabaseError::Query(message)))
                        if message == format!("MongoDB command failed ({error_code})") =>
                    {
                        Some(error_code)
                    }
                    Err(other) => return Err(other.into()),
                }
            } else {
                let result = adapter
                    .transaction(move |mut tx| {
                        _ = counter.fetch_add(1, Ordering::Relaxed);
                        Box::pin(async move {
                            tx.update(
                                "user",
                                &[MongoPredicate::equal("email", EMAIL)],
                                doc! { "name": "Transactional" },
                            )
                            .await
                        })
                    })
                    .await;
                match result {
                    Ok(_) => None,
                    Err(MongoError::Driver(driver)) => match driver.kind.as_ref() {
                        ErrorKind::Command(failure) => Some(failure.code),
                        _ => return Err(driver.into()),
                    },
                    Err(other) => return Err(other.into()),
                }
            };
            let stored = adapter
                .get_user_by_id(&user.id)
                .await?
                .ok_or("Missing transaction probe user")?;
            let follow_up = db.run_command(doc! {
                "update": "user", "updates": [{ "q": { "email": EMAIL }, "u": { "$set": { "name": "Follow-up" } } }],
                "maxTimeMS": 2000,
            }).await?;
            observations[mode][case] = json!({
                "attempts": attempts.load(Ordering::Relaxed),
                "error": error,
                "stored": stored.name,
                "unlocked": follow_up.get_i32("nModified")? == 1,
            });
        }
    }
    Ok(observations)
}
