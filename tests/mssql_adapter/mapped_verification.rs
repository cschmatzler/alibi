use alibi::config::{DatabaseIdStrategy, VerificationDatabaseConfig};
use alibi::mssql::MssqlStore;
use alibi::store::{TransactionStore, VerificationStore};
use alibi::verification::{VerificationCreation, VerificationPublication};
use alibi::{AuthConfig, AuthError, AuthResult, CreateVerification, UpdateVerification};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

const TABLE: &str = "verificationMappedFixture";
const IDENTIFIER: &str = "mapped-challenge";

pub(super) fn mapping() -> VerificationDatabaseConfig {
    VerificationDatabaseConfig {
        table_name: TABLE.into(),
        columns: [
            ("identifier", "challengeKey"),
            ("value", "secretValue"),
            ("expiresAt", "deadline at"),
            ("createdAt", "issuedAt"),
            ("updatedAt", "changedAt"),
        ]
        .map(|(field, name)| (field.to_owned(), name.to_owned()))
        .into(),
    }
}

fn expiry() -> DateTime<Utc> {
    "2099-12-01T04:05:06.789Z"
        .parse()
        .expect("fixed fixture date")
}

async fn create(store: &MssqlStore, value: &str, second: u32) -> AuthResult<()> {
    use chrono::Timelike as _;
    let timestamp = expiry().with_second(second).expect("fixed fixture second");
    _ = store
        .create_verification_record(
            VerificationCreation {
                additional_fields: Default::default(),
                id: None,
                identifier: IDENTIFIER.into(),
                value: value.into(),
                expires_at: expiry(),
                created_at: timestamp,
                updated_at: timestamp,
            },
            VerificationPublication {
                store_in_database: true,
                secondary_storage: None,
                cache_key: IDENTIFIER.into(),
            },
        )
        .await?;
    Ok(())
}

pub(super) async fn exercise_upgrade(canonical: &MssqlStore) -> AuthResult<Value> {
    create(canonical, "older", 1).await?;
    let database = canonical.database();
    let mut config = AuthConfig::new("local-sql-server-mapped-verification-secret");
    config.advanced.database.generate_id = Some(DatabaseIdStrategy::Uuid);
    let mut invalid = mapping();
    _ = invalid
        .columns
        .insert("updatedAt".into(), "IssuedAt".into());
    config.verification.database = Some(invalid);
    let store = MssqlStore::new(config.clone(), database.clone());
    assert!(matches!(
        store.migrate_core().await,
        Err(AuthError::Config(_))
    ));
    assert!(
        canonical
            .get_latest_verification_by_identifier(IDENTIFIER)
            .await?
            .is_some()
    );

    config.verification.database = Some(mapping());
    let store = MssqlStore::new(config.clone(), database.clone());
    assert!(matches!(
        store.check_schema().await,
        Err(AuthError::SchemaMismatch(_))
    ));
    store.migrate_core().await?;
    store.migrate_core().await?;
    store.check_schema().await?;
    let mut swapped = mapping();
    _ = swapped
        .columns
        .insert("identifier".into(), "secretValue".into());
    _ = swapped
        .columns
        .insert("value".into(), "challengeKey".into());
    config.verification.database = Some(swapped);
    let swapped_store = MssqlStore::new(config, database.clone());
    swapped_store.migrate_core().await?;
    assert!(
        swapped_store
            .get_verification(IDENTIFIER, "older")
            .await?
            .is_some()
    );
    store.migrate_core().await?;
    create(&store, "latest", 2).await?;
    let before = store
        .list_verifications_by_identifier(IDENTIFIER, 2, 0)
        .await?
        .into_iter()
        .map(|record| record.value)
        .collect::<Vec<_>>();
    assert_eq!(before, ["latest", "older"]);
    let latest = store
        .get_verification(IDENTIFIER, "latest")
        .await?
        .ok_or_else(|| AuthError::internal("The mapped verification row is missing"))?;
    assert_eq!(latest.expires_at, expiry());
    assert!(
        store
            .compare_and_swap_verification(&latest.id, "latest", "claimed", expiry())
            .await?
    );
    assert!(store.get_verification_by_value("latest").await?.is_none());
    let (left, right) = tokio::join!(
        store.consume_verification_by_identifier(IDENTIFIER),
        store.consume_verification_by_identifier(IDENTIFIER),
    );
    let winners = [left?, right?]
        .into_iter()
        .flatten()
        .map(|record| record.value)
        .collect::<Vec<_>>();
    assert_eq!(winners, ["claimed"]);
    let missing = store
        .get_latest_verification_by_identifier(IDENTIFIER)
        .await?
        .is_none();
    assert!(missing);
    let schema = database.default_schema().await?;
    let tables = database.tables(false).await?;
    assert!(
        !tables
            .iter()
            .any(|table| table.name == "verification" && table.schema.as_deref() == Some(&schema))
    );
    let table = tables
        .iter()
        .find(|table| table.name == TABLE && table.schema.as_deref() == Some(&schema))
        .ok_or_else(|| AuthError::internal("The mapped verification table is missing"))?;
    let columns = table
        .columns
        .iter()
        .map(|column| {
            (
                column.name.clone(),
                json!([
                    column.data_type,
                    column.is_nullable,
                    column.has_default_value
                ]),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let indexes = database
        .indexes(&schema)
        .await?
        .into_iter()
        .filter(|index| index.table == TABLE && index.valid && !index.partial && !index.unique)
        .map(|index| {
            index
                .columns
                .into_iter()
                .map(|column| column.name)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(indexes, [vec!["challengeKey".to_owned()]]);
    Ok(json!({ "before": before, "winners": winners, "missing": missing, "columns": columns }))
}

pub(super) async fn exercise_serial(store: &MssqlStore) -> AuthResult<()> {
    store.check_schema().await?;
    let row = store
        .create_verification(CreateVerification {
            identifier: IDENTIFIER.into(),
            value: "serial".into(),
            expires_at: expiry(),
        })
        .await?;
    assert!(row.id.parse::<i32>().is_ok());
    let updated = store
        .update_verification_by_identifier(
            IDENTIFIER,
            UpdateVerification {
                additional_fields: Default::default(),
                value: Some("updated".into()),
                expires_at: None,
            },
        )
        .await?
        .ok_or_else(|| AuthError::internal("The serial verification row is missing"))?;
    assert_eq!(updated.id(), Some(row.id.as_str()));
    assert_eq!(updated.value()?, "updated");
    store.delete_verification(&row.id).await?;
    assert!(
        store
            .get_verification_by_identifier(IDENTIFIER)
            .await?
            .is_none()
    );
    let database = store.database();
    assert!(
        database
            .indexes(&database.default_schema().await?)
            .await?
            .iter()
            .any(|index| index.table == TABLE
                && index.name == "verificationMappedFixture_challengeKey_idx")
    );
    Ok(())
}
