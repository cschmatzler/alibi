#![cfg(feature = "mongodb")]

use alibi::config::FindManyLimit;
use alibi::field_policy::{FieldConfig, FieldValues, SessionFields};
use alibi::mongodb::driver::bson::{Bson, Document, Uuid, doc};
use alibi::mongodb::driver::options::IndexOptions;
use alibi::mongodb::driver::{Client, Collection, Database, IndexModel};
use alibi::mongodb::{
    MongoAdapter, MongoConnector, MongoError, MongoField, MongoIdType, MongoJoin, MongoMatchMode,
    MongoModel, MongoOperator, MongoOptions, MongoPredicate, MongoQuery, MongoResult, MongoSchema,
    MongoSort,
};
use alibi::store::{
    AccountStore, ApiKeyStore, ConsumeApiKeyResult, CreateOAuthClient, CreateOAuthResource,
    CreateOAuthToken, DeviceCodeStore, InvitationStore, JwkStore, MemberPageQuery, MemberStore,
    OAuthClientStore, OAuthTokenKind, OrganizationRoleStore, OrganizationStore, PasskeyStore,
    ScimGroupPatch, ScimUserAttributes, SessionStore, SsoProvider, SsoProviderStore,
    SsoProviderUpdate, StripeSubscriptionLookup, StripeSubscriptionStore, TeamStore,
    TransactionStore, TwoFactorStore, UserStore, VerificationStore, WalletAddressStore,
    oauth_clients::{OAuthClientRegistrationReplacement, PersistOAuthClientRegistration},
    scim::{
        CreateScimGroup, CreateScimManagedConnection, CreateScimUser,
        DecommissionScimManagedConnection, RevokeScimManagedCredential,
        RotateScimManagedCredential, ScimManagedConnectionEventQuery,
    },
};
use alibi::types::{
    AddTeamMemberResult, CreateOrganizationRole, CreateTeam, OrganizationPermissions,
    OrganizationRoleSelector, UpdateOrganizationRole, UpdatePasskeyAuthentication,
};
use alibi::utils::json::JsValue;
use alibi::verification::{VerificationCreation, VerificationPublication};
use alibi::{
    Alibi, AuthAccount, AuthConfig, AuthError, CreateAccount, CreateApiKey, CreateDeviceCode,
    CreateInvitation, CreateJwk, CreateMember, CreateOrganization, CreatePasskey, CreateSession,
    CreateTwoFactor, CreateUser, CreateVerification, CreateWalletAddress, DatabaseError,
    InvitationStatus, ListUsersParams, UpdateAccount, UpdateApiKey, UpdateDeviceCode,
    UpdateOrganization, UpdateUser,
};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::TryStreamExt;
use serde_json::json;
use std::fmt::Debug;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::Context, prelude::*};

#[path = "mongodb_adapter/api_key.rs"]
mod api_key;
#[path = "mongodb_adapter/transaction.rs"]
mod transaction;
#[path = "mongodb_adapter/verification.rs"]
mod verification;

fn disposable_database(client: &Client) -> Database {
    client.database(&format!(
        "alibi_{}",
        Uuid::new().to_string().replace('-', "")
    ))
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL and the installed pinned reference-server dependencies"]
async fn mongodb_model_operations_match_the_published_adapter()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    for (mode, id_type, plugin_fields) in [
        ("objectId", MongoIdType::ObjectId, false),
        ("objectId", MongoIdType::ObjectId, true),
        ("uuid", MongoIdType::Uuid, false),
        ("uuid", MongoIdType::Uuid, true),
    ] {
        let candidate = disposable_database(&client);
        let reference = disposable_database(&client);
        let result: Result<(), Box<dyn std::error::Error>> = async {
            let adapter = MongoAdapter::new(
                candidate.clone(),
                MongoOptions {
                    id_type,
                    use_plural: true,
                    ..Default::default()
                },
                MongoModel::auth_defaults()
                    .into_iter()
                    .chain(MongoModel::security_plugin_defaults()),
            )?;
            let adapter = std::sync::Arc::new(if plugin_fields {
                adapter
            } else {
                adapter.with_verification_fields(verification::fields())
            });
            let mut got = observe_mongo_model_operations(&adapter, id_type).await?;
            got["verificationFields"] = verification::observe(adapter, plugin_fields).await?;
            let expected = tokio::process::Command::new("node")
                .arg("fixtures/mongodb-adapter-probe.mjs")
                .arg(mode)
                .arg(reference.name())
                .arg(if plugin_fields { "plugin" } else { "application" })
                .current_dir(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/compat/reference-server"
                ))
                .kill_on_drop(true)
                .output()
                .await?;
            if !expected.status.success() {
                return Err(format!(
                    "The published MongoDB adapter probe failed for {mode} ({}): {}",
                    expected.status,
                    String::from_utf8_lossy(&expected.stderr)
                )
                .into());
            }
            let expected: serde_json::Value = serde_json::from_slice(&expected.stdout)?;
            assert_eq!(got, expected, "{mode}, plugin fields: {plugin_fields}");
            Ok(())
        }
        .await;
        let candidate_cleanup = candidate.drop().await;
        let reference_cleanup = reference.drop().await;
        result?;
        candidate_cleanup?;
        reference_cleanup?;
    }
    Ok(())
}

async fn observe_mongo_model_operations(
    adapter: &MongoAdapter,
    id_type: MongoIdType,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let id = |sequence| match id_type {
        MongoIdType::Uuid => format!("51bfaaaa-460d-4372-9dc1-240c1b83000{sequence}"),
        _ => format!("5c886e4ff47138388e0405e{sequence}"),
    };
    let instant = chrono::DateTime::parse_from_rfc3339("2026-03-01T10:20:30.123Z")?;
    let now = alibi::mongodb::driver::bson::DateTime::from_millis(instant.timestamp_millis());
    let mut operations = adapter.operations();
    for (sequence, name, email) in [
        (1, "Alice", "Alice+dev@example.test"),
        (2, "Bob", "Bob@example.test"),
    ] {
        operations.create("user", doc! {
            "id": id(sequence), "name": name, "email": email, "emailVerified": false, "uses": 0,
            "createdAt": now, "updatedAt": now,
        }).await?;
    }
    for (sequence, owner, token) in [(3, 1, "first"), (4, 1, "second"), (5, 2, "third")] {
        operations
            .create(
                "session",
                doc! {
                    "id": id(sequence), "token": token, "userId": id(owner), "expiresAt": now,
                    "createdAt": now, "updatedAt": now,
                },
            )
            .await?;
    }
    let users = operations
        .find_many(
            "user",
            MongoQuery {
                filter: &[MongoPredicate {
                    operator: MongoOperator::EndsWith,
                    mode: MongoMatchMode::Insensitive,
                    ..MongoPredicate::equal("email", "@EXAMPLE.TEST")
                }],
                sort: Some(MongoSort {
                    field: "name",
                    descending: true,
                }),
                select: Some(&["id", "name"]),
                offset: Some(1.0),
                limit: Some(1.0),
                ..MongoQuery::default()
            },
        )
        .await?;
    let first = id(1);
    let user = [MongoPredicate::equal("id", first.as_str())];
    let joined = operations
        .find_one(
            "user",
            MongoQuery {
                filter: &user,
                joins: &[MongoJoin {
                    model: "session",
                    from: "id",
                    to: "userId",
                    one: false,
                    limit: Some(1.0),
                }],
                ..MongoQuery::default()
            },
        )
        .await?
        .unwrap();
    let guard = [
        MongoPredicate::equal("id", first.as_str()),
        MongoPredicate::equal("emailVerified", false),
    ];
    let mut competing = adapter.operations();
    let (a, b) = tokio::join!(
        operations.increment_one(
            "user",
            &guard,
            doc! { "uses": 1 },
            doc! { "emailVerified": true }
        ),
        competing.increment_one(
            "user",
            &guard,
            doc! { "uses": 1 },
            doc! { "emailVerified": true }
        ),
    );
    let won = [a?, b?].into_iter().flatten().count();
    let token = [MongoPredicate::equal("token", "second")];
    let consumed = operations.consume_one("session", &token).await?.unwrap();
    let failed = adapter
        .transaction(|mut transaction| {
            Box::pin(async move {
                _ = transaction
                    .update_many("user", &[], doc! { "name": "rolled back" })
                    .await?;
                Err::<(), _>(MongoError::UnknownModel("fixture rollback".into()))
            })
        })
        .await;
    let persisted = operations
        .find_one(
            "user",
            MongoQuery {
                filter: &user,
                ..MongoQuery::default()
            },
        )
        .await?
        .unwrap();
    let missing = operations
        .find_one(
            "session",
            MongoQuery {
                filter: &token,
                select: Some(&["token"]),
                ..MongoQuery::default()
            },
        )
        .await?;
    let remaining = operations
        .count("session", &[MongoPredicate::equal("userId", first.as_str())])
        .await?;
    let raw_user = adapter
        .database()
        .collection::<Document>("users")
        .find_one(doc! { "email": "Alice+dev@example.test" })
        .await?
        .unwrap();
    let raw_session = adapter
        .database()
        .collection::<Document>("sessions")
        .find_one(doc! { "token": "first" })
        .await?
        .unwrap();
    let wire_id = |id: Option<&Bson>| match id {
        Some(Bson::ObjectId(_)) => "objectId",
        Some(Bson::Binary(binary))
            if binary.subtype == alibi::mongodb::driver::bson::spec::BinarySubtype::Uuid =>
        {
            "uuid"
        }
        _ => "invalid",
    };
    let date = |row: &Document| -> Result<String, Box<dyn std::error::Error>> {
        let millis = row.get_datetime("expiresAt")?.timestamp_millis();
        Ok(chrono::DateTime::from_timestamp_millis(millis)
            .ok_or("invalid fixture date")?
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    };
    let session = |row: &Document| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(json!({
            "id": row.get_str("id")?, "token": row.get_str("token")?,
            "userId": row.get_str("userId")?, "expiresAt": date(row)?,
        }))
    };
    let joined = joined
        .get_array("session")?
        .iter()
        .map(|row| session(row.as_document().ok_or("invalid joined session")?))
        .collect::<Result<Vec<_>, _>>()?;
    let passkey = adapter
        .create_passkey(CreatePasskey {
            user_id: id(1),
            credential_id: "mongo-credential".into(),
            public_key: "fixture-public".into(),
            counter: 1,
            device_type: "singleDevice".into(),
            backed_up: false,
            name: JsValue::Undefined,
            transports: JsValue::Null,
            created_at: JsValue::Undefined,
            aaguid: JsValue::Undefined,
        })
        .await?;
    let stored_passkey = adapter
        .get_passkey_by_id(&passkey.id)
        .await?
        .ok_or("Missing stored passkey")?;
    let optional_passkey_fields = |passkey: &alibi::Passkey| -> Result<_, serde_json::Error> {
        let value = serde_json::to_value(passkey)?;
        Ok(["name", "transports", "createdAt", "aaguid"]
            .into_iter()
            .filter_map(|field| {
                value
                    .get(field)
                    .map(|value| (field.to_owned(), value.clone()))
            })
            .collect::<serde_json::Map<_, _>>())
    };
    let uuid_forms = if id_type == MongoIdType::Uuid {
        let wrapped = format!("{{{first}}}");
        let urn = format!("urn:uuid:{first}");
        let mut matches = Vec::new();
        for spelling in [
            first.clone(),
            first.to_uppercase(),
            first.replace('-', ""),
            wrapped.clone(),
            urn.clone(),
            format!("{first}\n"),
        ] {
            let observed = operations
                .find_one(
                    "user",
                    MongoQuery {
                        filter: &[MongoPredicate::equal("id", spelling)],
                        select: Some(&["id"]),
                        ..MongoQuery::default()
                    },
                )
                .await?;
            matches.push(
                observed.as_ref().and_then(|row| row.get_str("id").ok()) == Some(first.as_str()),
            );
        }
        let wrapped_count = operations
            .count(
                "user",
                &[MongoPredicate {
                    operator: MongoOperator::In,
                    ..MongoPredicate::equal(
                        "id",
                        Bson::Array(vec![wrapped.clone().into(), urn.into()]),
                    )
                }],
            )
            .await?;
        _ = operations
            .create(
                "session",
                doc! {
                    "token": "wrapped-owner", "userId": wrapped, "expiresAt": now,
                    "createdAt": now, "updatedAt": now,
                },
            )
            .await?;
        let linked = adapter
            .database()
            .collection::<Document>("sessions")
            .find_one(doc! { "token": "wrapped-owner" })
            .await?
            .ok_or("Missing wrapped-owner session")?;
        json!({ "matches": matches, "wrappedCount": wrapped_count, "storedOwner": linked.get("userId") })
    } else {
        serde_json::Value::Null
    };
    Ok(json!({
        "users": users, "joined": joined, "won": won, "consumed": session(&consumed)?,
        "missing": missing, "remaining": remaining,
        "rolledBack": matches!(failed, Err(MongoError::UnknownModel(model)) if model == "fixture rollback"),
        "persisted": {
            "name": persisted.get_str("name")?, "emailVerified": persisted.get_bool("emailVerified")?,
            "uses": persisted.get_i32("uses")?,
        },
        "passkey": {
            "created": optional_passkey_fields(&passkey)?,
            "stored": optional_passkey_fields(&stored_passkey)?,
        },
        "uuidForms": uuid_forms,
        "wire": {
            "id": wire_id(raw_user.get("_id")), "owner": wire_id(raw_session.get("userId")),
            "date": date(&raw_session)?,
        },
    }))
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_oauth_registration_is_atomic_and_discovery_keeps_existing_links()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            default_find_many_limit: 1.0,
            ..Default::default()
        },
        MongoModel::oauth_provider_defaults(false),
    )?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let now = Utc::now();
        let owner = "5c886e4ff47138388e0405ea";
        let client_id = "5c886e4ff47138388e0405eb";
        let first = "https://resource.example.test/first";
        let second = "https://resource.example.test/second";
        for identifier in [first, second] {
            adapter
                .create_oauth_resource(CreateOAuthResource {
                    identifier: identifier.into(),
                    created_at: now,
                    metadata: json!({"allowedScopes":["read"],"customClaims":{"tenant":"a"}}),
                })
                .await?;
        }
        let mut registration = PersistOAuthClientRegistration {
            client: CreateOAuthClient {
                client_id: client_id.into(),
                user_id: Some(owner.into()),
                client_secret: None,
                metadata: json!({
                    "client_discovery_id":"discovery",
                    "redirect_uris":["https://client.example.test/return"],
                    "metadata":{"tenant":"a"}
                }),
                created_at: now,
            },
            replacement: None,
            resources: vec![first.into(), "https://missing.example.test/".into()],
            updated_at: now,
        };
        assert!(
            adapter
                .persist_oauth_client_registration(registration.clone())
                .await
                .is_err()
        );
        assert!(adapter.get_oauth_client(client_id).await?.is_none());
        assert!(!adapter.has_oauth_client_resource(client_id, first).await?);

        registration.resources = vec![first.into()];
        let original = adapter
            .persist_oauth_client_registration(registration.clone())
            .await?
            .unwrap();
        let first_link = adapter.list_oauth_client_resources(client_id).await?[0].clone();
        registration.resources.push(second.into());
        registration.replacement = Some(OAuthClientRegistrationReplacement {
            discovery_id: "discovery".into(),
            existing_created_at: original.created_at,
        });
        registration.client.metadata = json!({"client_name":"Updated"});
        registration.updated_at = now + ChronoDuration::seconds(1);
        let updated = adapter
            .persist_oauth_client_registration(registration)
            .await?
            .unwrap();
        assert_eq!(updated.id, original.id);
        assert_eq!(updated.metadata["client_name"], "Updated");
        assert_eq!(updated.metadata["tenant"], "a");
        assert_eq!(
            updated.metadata["redirect_uris"],
            original.metadata["redirect_uris"]
        );
        assert_eq!(
            adapter.list_oauth_client_resources(client_id).await?.len(),
            1
        );
        assert!(adapter.has_oauth_client_resource(client_id, second).await?);
        let links = database.collection::<Document>("oauthClientResource");
        let raw_link = links
            .find_one(doc! {"clientId":client_id,"resourceId":first})
            .await?
            .unwrap();
        assert_eq!(raw_link.get_object_id("_id")?.to_hex(), first_link.id);
        assert_eq!(
            raw_link.get_datetime("createdAt")?.timestamp_millis(),
            first_link.created_at.unwrap().timestamp_millis()
        );
        let raw = database
            .collection::<Document>("oauthClient")
            .find_one(doc! {"clientId":client_id})
            .await?
            .unwrap();
        assert_eq!(raw.get_object_id("userId")?.to_hex(), owner);
        assert!(matches!(raw.get("createdAt"), Some(Bson::DateTime(_))));
        assert_eq!(raw.get_array("redirectUris")?.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(raw.get_str("metadata")?)?,
            json!({"tenant":"a"})
        );
        Ok(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_oauth_assertion_and_refresh_claims_have_one_winner()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions::default(),
        MongoModel::oauth_provider_defaults(false),
    )?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let now = Utc::now();
        let expires = now + ChronoDuration::minutes(1);
        let (first, second) = tokio::join!(
            adapter.claim_oauth_client_assertion("assertion-digest", expires),
            adapter.claim_oauth_client_assertion("assertion-digest", expires),
        );
        assert_ne!(first?, second?);

        let session_id = "5c886e4ff47138388e0405ec";
        let token = adapter
            .create_oauth_token(
                OAuthTokenKind::Refresh,
                CreateOAuthToken {
                    token: "refresh-digest".into(),
                    client_id: "example".into(),
                    user_id: None,
                    session_id: Some(session_id.into()),
                    authorization_code_id: Some("code".into()),
                    metadata: json!({"scopes":["openid"],"confirmation":{"jkt":"thumbprint"}}),
                    created_at: now,
                    expires_at: expires,
                },
            )
            .await?;
        let (first, second) = tokio::join!(
            adapter.claim_oauth_refresh_rotation_by_id(&token.id, now, Some(expires)),
            adapter.claim_oauth_refresh_rotation(&token.token, now, Some(expires)),
        );
        assert_ne!(first?, second?);
        adapter
            .store_oauth_refresh_replay(&token.id, "encrypted-response")
            .await?;
        let restored = adapter
            .get_oauth_token(OAuthTokenKind::Refresh, &token.token)
            .await?
            .unwrap();
        assert_eq!(
            restored.metadata["rotationReplayResponse"],
            "encrypted-response"
        );
        assert_eq!(
            restored.metadata["confirmation"],
            json!({"jkt":"thumbprint"})
        );
        assert_eq!(restored.metadata["rotatedAt"], restored.metadata["revoked"]);
        let raw = database
            .collection::<Document>("oauthRefreshToken")
            .find_one(doc! {"token":&token.token})
            .await?
            .unwrap();
        assert_eq!(raw.get_object_id("sessionId")?.to_hex(), session_id);
        assert_eq!(
            raw.get_datetime("rotationReplayExpiresAt")?
                .timestamp_millis(),
            expires.timestamp_millis()
        );
        assert_eq!(raw.get_array("scopes")?, &[Bson::String("openid".into())]);
        adapter
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let rows = tx
                        .list_oauth_tokens_for_session(OAuthTokenKind::Refresh, session_id)
                        .await?;
                    assert_eq!(rows.len(), 1);
                    assert_eq!(rows[0].id, token.id);
                    Ok(Box::new(()) as alibi::store::BoxedTransactionValue)
                })
            }))
            .await?;
        Ok(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_stripe_subscription_and_customer_links_use_registered_models()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let mut models = MongoModel::auth_defaults();
    _ = models[0].fields.insert(
        "stripeCustomerId".into(),
        MongoField::new("billing_customer"),
    );
    let mut subscription = MongoModel::stripe_subscription_default();
    subscription.collection = Some("billing_subscriptions".into());
    _ = subscription
        .fields
        .insert("trialStart".into(), MongoField::new("trial_start"));
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            default_find_many_limit: 1.0,
            ..Default::default()
        },
        models
            .into_iter()
            .chain(MongoModel::organization_defaults())
            .chain([subscription]),
    )?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let user = adapter
            .create_user(CreateUser::new().with_email("stripe@example.test"))
            .await?;
        let organization = adapter
            .create_organization(CreateOrganization::new("Stripe", "stripe"))
            .await?;
        let customer = "cus_branch";
        adapter
            .link_stripe_customer(&user.id, false, customer)
            .await?;
        adapter
            .link_stripe_customer(&organization.id, true, customer)
            .await?;
        assert_eq!(
            adapter
                .stripe_customer_id(&user.id, false)
                .await?
                .as_deref(),
            Some(customer)
        );
        let references = adapter
            .stripe_customer_references(customer, true, 1)
            .await?;
        assert_eq!(references.len(), 2);
        assert_eq!(
            (&references[0].reference_id, references[0].organization),
            (&user.id, false)
        );
        assert_eq!(
            (&references[1].reference_id, references[1].organization),
            (&organization.id, true)
        );

        let pending = adapter
            .create_subscription(None, &organization.id, "team", customer, json!(3))
            .await?;
        assert_eq!(pending.status, "incomplete");
        assert!(!adapter.has_trialed(&organization.id).await?);
        assert_eq!(
            adapter
                .find_incomplete_subscription(&organization.id)
                .await?
                .unwrap()
                .id,
            pending.id
        );
        let changes = json!({
            "status":"active","stripeSubscriptionId":"sub_branch",
            "trialStart":"2026-01-01T00:00:00.000Z","cancelAt":null
        });
        let updated = adapter
            .update_subscription_returning(&pending.id, changes.as_object().unwrap().clone())
            .await?
            .ok_or("missing Stripe subscription postimage")?;
        assert_eq!(updated.status, "active");
        assert_eq!(updated.fields["stripeSubscriptionId"], "sub_branch");
        assert!(
            adapter
                .find_incomplete_subscription(&organization.id)
                .await?
                .is_none()
        );
        assert!(adapter.has_trialed(&organization.id).await?);
        let active = adapter
            .find_subscription(StripeSubscriptionLookup::StripeId("sub_branch"))
            .await?
            .unwrap();
        assert_eq!(active.id, pending.id);
        assert_eq!(active.fields["trialStart"], "2026-01-01T00:00:00.000Z");
        assert_eq!(active.fields["seats"].as_f64(), Some(3.0));
        assert_eq!(
            adapter
                .list_active_subscriptions(&organization.id, 0)
                .await?
                .len(),
            0
        );
        assert_eq!(
            adapter
                .list_active_subscriptions(&organization.id, 1)
                .await?[0]
                .id,
            pending.id
        );
        assert_eq!(
            adapter
                .list_stripe_customer_subscriptions(customer, 1)
                .await?[0]
                .id,
            pending.id
        );
        let stored = database
            .collection::<Document>("billing_subscriptions")
            .find_one(doc! {"stripeSubscriptionId":"sub_branch"})
            .await?
            .unwrap();
        assert_eq!(stored.get_str("referenceId")?, organization.id);
        assert!(matches!(stored.get("trial_start"), Some(Bson::DateTime(_))));
        assert!(matches!(stored.get("cancelAt"), Some(Bson::Null)));
        adapter.delete_subscription(&pending.id).await?;
        assert!(
            adapter
                .find_subscription(StripeSubscriptionLookup::LocalId(&pending.id))
                .await?
                .is_none()
        );
        Ok(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_mounted_store_retains_managed_scim_credential_history()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            default_find_many_limit: 1.0,
            ..Default::default()
        },
        MongoModel::auth_defaults()
            .into_iter()
            .chain(MongoModel::scim_managed_defaults(false))
            .chain([MongoModel::scim_connection_binding_default(false)]),
    )?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let auth = Alibi::<MongoSchema>::new(
            AuthConfig::new("gnU1rdJ_kH4Samx3IkyJqfE4Ul0eI9Qa7duTw5K66Us")
                .base_url("https://auth.example.test"),
        )
        .store(adapter)
        .build()
        .await?;
        let store = auth.store();
        let created_at = Utc::now();
        let connection = CreateScimManagedConnection {
            creation_request_id: "managed-request".into(),
            connection_id: "managed-connection".into(),
            provisioning_domain_id: "managed-domain".into(),
            actor_id: "manager".into(),
            credential_id: "managed-first".into(),
            token_digest: "stored-digest".into(),
            serialized_scopes: r#"["users:read"]"#.into(),
            expires_at: created_at + ChronoDuration::hours(1),
            created_at,
        };
        let (first, second) = tokio::join!(
            store.create_scim_managed_connection(connection.clone()),
            store.create_scim_managed_connection(connection.clone()),
        );
        let (winner, rejection) = if first.is_ok() {
            (first, second)
        } else {
            (second, first)
        };
        let original = winner?;
        assert!(matches!(rejection, Err(AuthError::Api { status: 409, .. })));
        assert_eq!(original.connection.revision, 2);
        assert_eq!(
            original.credential.connection_record_id,
            original.connection.id
        );
        let rotation = RotateScimManagedCredential {
            connection_id: connection.connection_id.clone(),
            provisioning_domain_id: connection.provisioning_domain_id.clone(),
            actor_id: connection.actor_id.clone(),
            credential_id: "managed-second".into(),
            token_digest: connection.token_digest.clone(),
            serialized_scopes: connection.serialized_scopes.clone(),
            expires_at: connection.expires_at + ChronoDuration::hours(2),
            created_at: connection.created_at + ChronoDuration::seconds(1),
            max_active_credentials: 2,
        };
        let second = store
            .rotate_scim_managed_credential(rotation.clone())
            .await?
            .unwrap();
        assert_eq!(second.connection.revision, 3);
        let over_limit = RotateScimManagedCredential {
            credential_id: "managed-third".into(),
            ..rotation
        };
        assert!(matches!(
            store.rotate_scim_managed_credential(over_limit).await,
            Err(AuthError::Api { status: 409, .. })
        ));
        store
            .record_scim_credential_use(&second.credential.id, None, created_at)
            .await?;
        store
            .record_scim_credential_use(
                &second.credential.id,
                None,
                created_at + ChronoDuration::minutes(1),
            )
            .await?;
        let used = store
            .find_scim_managed_credential(&second.credential.credential_id)
            .await?
            .unwrap();
        assert_eq!(
            used.last_used_at.unwrap().timestamp_millis(),
            created_at.timestamp_millis()
        );
        let revoke = RevokeScimManagedCredential {
            connection_id: connection.connection_id.clone(),
            provisioning_domain_id: connection.provisioning_domain_id.clone(),
            actor_id: connection.actor_id.clone(),
            credential_id: original.credential.credential_id,
        };
        assert_eq!(
            store
                .revoke_scim_managed_credential(revoke.clone())
                .await?
                .unwrap()
                .revision,
            4
        );
        assert_eq!(
            store
                .revoke_scim_managed_credential(revoke)
                .await?
                .unwrap()
                .revision,
            4
        );
        let decommission = DecommissionScimManagedConnection {
            connection_id: connection.connection_id,
            provisioning_domain_id: connection.provisioning_domain_id,
            actor_id: connection.actor_id,
        };
        assert_eq!(
            store
                .decommission_scim_managed_connection(decommission.clone(), false)
                .await?
                .unwrap()
                .status,
            "decommissioning"
        );
        assert_eq!(
            store
                .decommission_scim_managed_connection(decommission.clone(), true)
                .await?
                .unwrap()
                .status,
            "decommissioned"
        );
        let state = store
            .get_scim_managed_connection(
                &decommission.connection_id,
                &decommission.provisioning_domain_id,
            )
            .await?
            .unwrap();
        assert_eq!(state.credentials.len(), 2);
        assert_eq!(state.credentials[0].status, "decommissioned");
        assert_eq!(state.credentials[1].status, "revoked");
        let events = store
            .list_scim_managed_connection_events(
                &decommission.connection_id,
                &decommission.provisioning_domain_id,
                ScimManagedConnectionEventQuery {
                    limit: 2,
                    offset: 1,
                    descending: true,
                },
            )
            .await?
            .unwrap();
        assert_eq!(events.total, 6);
        assert_eq!(
            events
                .events
                .iter()
                .map(|event| event.kind.as_str())
                .collect::<Vec<_>>(),
            ["connection.decommissioning", "credential.revoked"]
        );
        let binding = store
            .active_scim_connection_binding("external", "domain", "binding")
            .await?;
        let lease = store
            .acquire_scim_decommission_lease(binding.clone())
            .await?
            .unwrap();
        assert!(
            store
                .acquire_scim_decommission_lease(binding.clone())
                .await?
                .is_none()
        );
        let lease_id = lease.decommission_lease_id.clone().unwrap();
        store
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let current = tx.get_scim_connection_binding(&lease.id).await?.unwrap();
                    assert_eq!(
                        current.decommission_lease_id.as_deref(),
                        Some(lease_id.as_str())
                    );
                    assert!(tx.renew_scim_decommission_lease(&lease, &lease_id).await?);
                    let checkpoint = tx
                        .advance_scim_decommission(&lease, &lease_id, Some("cursor"), 2, false)
                        .await?
                        .unwrap();
                    assert_eq!(checkpoint.decommission_status, "complete");
                    assert_eq!(checkpoint.decommission_reconciled_user_count, 2);
                    assert_eq!(checkpoint.decommission_batch_count, 1);
                    assert!(checkpoint.decommission_lease_id.is_none());
                    Ok(Box::new(()) as alibi::store::BoxedTransactionValue)
                })
            }))
            .await?;
        let terminal = store
            .terminal_scim_connection_binding("external", Some("domain"), "binding")
            .await?;
        assert_eq!(
            terminal.decommission_cursor_user_id.as_deref(),
            Some("cursor")
        );
        assert!(
            store
                .terminal_scim_connection_binding("external", Some("different"), "binding")
                .await
                .is_err()
        );
        Ok(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_scim_provisioning_projects_groups_and_preserves_user_tombstones()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            default_find_many_limit: 1.0,
            ..Default::default()
        },
        MongoModel::auth_defaults()
            .into_iter()
            .chain(MongoModel::scim_resource_defaults(false))
            .chain([MongoModel::scim_connection_binding_default(false)]),
    )?;
    let result: Result<(), Box<dyn std::error::Error>> = async {
        let auth = Alibi::<MongoSchema>::new(AuthConfig::new(
            "gnU1rdJ_kH4Samx3IkyJqfE4Ul0eI9Qa7duTw5K66Us",
        ))
        .store(adapter)
        .build()
        .await?;
        let store = auth.store();
        assert!(store.supports_scim_transactions());
        let connection = "workforce";
        let domain = "tenant";
        let binding = store
            .active_scim_connection_binding(connection, domain, "workforce-binding")
            .await?;
        let key = binding.connection_key;
        let created = store
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let owner = tx
                        .create_user(CreateUser::new().with_email("scim@example.test"))
                        .await?;
                    let now = Utc::now();
                    let (source, initial) = tx
                        .create_scim_user(
                            CreateScimUser {
                                connection_id: connection.into(),
                                provisioning_domain_id: domain.into(),
                                user_id: owner.id.clone(),
                                connection_user_key: "workforce-user".into(),
                                order_key: "user-001".into(),
                                created_at: now,
                                manage_profile: true,
                                tombstone_id: None,
                                attributes: ScimUserAttributes {
                                    user_name: "Employee".into(),
                                    user_name_key: "employee".into(),
                                    primary_email: "scim@example.test".into(),
                                    work_email_value_index: "email:scim@example.test".into(),
                                    email_value_index: "email:scim@example.test".into(),
                                    display_name: "Employee".into(),
                                    formatted_name: "Employee".into(),
                                    given_name: None,
                                    family_name: None,
                                    serialized_emails: "[]".into(),
                                    serialized_attributes: None,
                                    external_id: Some("directory-user".into()),
                                    external_id_key: Some("directory-key".into()),
                                    active: true,
                                },
                            },
                            true,
                        )
                        .await?;
                    assert!(initial[0].state.active);
                    assert!(initial[0].role_sources.is_empty());
                    let (group, projected) = tx
                        .create_scim_group(
                            CreateScimGroup {
                                connection_id: connection.into(),
                                provisioning_domain_id: domain.into(),
                                display_name: "Staff".into(),
                                display_name_key: "staff".into(),
                                external_id: None,
                                external_id_key: None,
                                order_key: "group-001".into(),
                                member_ids: vec![source.id.clone()],
                                created_at: now,
                            },
                            true,
                        )
                        .await?;
                    assert_eq!(projected[0].role_sources.len(), 1);
                    let (_, removed) = tx
                        .patch_scim_group(
                            &group.id,
                            connection,
                            domain,
                            ScimGroupPatch::Incremental {
                                desired: vec![(source.id.clone(), false)],
                                validate: Vec::new(),
                            },
                            true,
                        )
                        .await?;
                    assert!(removed[0].role_sources.is_empty());
                    let (_, added) = tx
                        .patch_scim_group(
                            &group.id,
                            connection,
                            domain,
                            ScimGroupPatch::Incremental {
                                desired: vec![(source.id.clone(), true)],
                                validate: vec![source.id.clone()],
                            },
                            true,
                        )
                        .await?;
                    assert_eq!(added[0].role_sources.len(), 1);
                    tx.fence_scim_connection(connection, &key).await?;
                    Ok(Box::new((owner.id, source.id, group.id))
                        as alibi::store::BoxedTransactionValue)
                })
            }))
            .await?;
        let (owner, source, group) = *created.downcast::<(String, String, String)>().unwrap();
        let page = store
            .list_scim_users(
                connection,
                &[("emailValueIndex".into(), "scim@example.test".into())],
                0,
                1,
            )
            .await?;
        assert_eq!(page.total_results, 1);
        assert_eq!(page.users[0].id, source);
        assert_eq!(
            store.scim_profile_source(&owner).await?.as_deref(),
            Some(source.as_str())
        );
        assert_eq!(
            store.scim_group_members(&group, connection).await?.members[0].id,
            source
        );
        assert_eq!(
            store.scim_projection_candidates(domain, None).await?[0].user_id,
            owner
        );
        store
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let (user, projected) = tx
                        .delete_scim_user(&source, connection, domain, true)
                        .await?;
                    assert!(!projected[0].state.active);
                    assert!(projected[0].role_sources.is_empty());
                    assert!(
                        tx.reconcile_scim_identity(&user)
                            .await?
                            .profile_source_id
                            .is_none()
                    );
                    Ok(Box::new(()) as alibi::store::BoxedTransactionValue)
                })
            }))
            .await?;
        assert_eq!(
            store
                .scim_group_members(&group, connection)
                .await?
                .persisted_count,
            0
        );
        let tombstone = store
            .find_scim_identity_tombstone(connection, "directory-key")
            .await?
            .unwrap();
        assert_eq!(tombstone.user_id, owner);
        assert_eq!(tombstone.profile, "manage");
        Ok(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_model_operations(adapter: &MongoAdapter) -> MongoResult<()> {
    let mut operations = adapter.operations();
    let user = operations
        .create("user", doc! { "email": "Alice+auth@example.test" })
        .await?;
    let id = user.get_str("id").unwrap().to_owned();
    let first = operations
        .create(
            "account",
            doc! { "owner": id.as_str(), "sort": 1, "available": true, "uses": 0 },
        )
        .await?;
    let second = operations
        .create(
            "account",
            doc! { "owner": id.as_str(), "sort": 2, "available": true, "uses": 0 },
        )
        .await?;
    let lookup = [
        MongoPredicate::equal("id", id.as_str()),
        MongoPredicate {
            operator: MongoOperator::Contains,
            mode: MongoMatchMode::Insensitive,
            connector: MongoConnector::Or,
            ..MongoPredicate::equal("email", "+AUTH@")
        },
        MongoPredicate {
            connector: MongoConnector::Or,
            ..MongoPredicate::equal("email", "other")
        },
    ];
    let user = operations
        .find_one(
            "user",
            MongoQuery {
                filter: &lookup,
                select: Some(&["email"]),
                joins: &[MongoJoin {
                    model: "account",
                    from: "id",
                    to: "owner",
                    one: false,
                    limit: Some(1.0),
                }],
                ..Default::default()
            },
        )
        .await?
        .unwrap();
    assert_eq!(user.get_str("email").unwrap(), "Alice+auth@example.test");
    assert!(!user.contains_key("id"));
    let accounts = user.get_array("account").unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        accounts[0].as_document().unwrap().get_str("owner").unwrap(),
        id
    );

    let owner = [MongoPredicate::equal("owner", id.as_str())];
    let page = operations
        .find_many(
            "account",
            MongoQuery {
                filter: &owner,
                sort: Some(MongoSort {
                    field: "sort",
                    descending: true,
                }),
                offset: Some(1.0),
                limit: Some(1.0),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(page, vec![first.clone()]);
    assert_eq!(operations.count("account", &owner).await?, 2);

    let second_id = second.get_str("id").unwrap().to_owned();
    let rejected = adapter
        .transaction(|mut transaction| {
            let target = [MongoPredicate::equal("id", second_id.as_str())];
            Box::pin(async move {
                assert!(transaction.consume_one("account", &target).await?.is_some());
                transaction.count("unknown_model", &[]).await
            })
        })
        .await;
    assert!(matches!(rejected, Err(MongoError::UnknownModel(_))));
    assert_eq!(operations.count("account", &owner).await?, 2);

    let guard = [
        MongoPredicate::equal("id", first.get_str("id").unwrap()),
        MongoPredicate::equal("available", true),
    ];
    let mut competing = adapter.operations();
    let (a, b) = tokio::join!(
        operations.increment_one(
            "account",
            &guard,
            doc! { "uses": 1 },
            doc! { "available": false }
        ),
        competing.increment_one(
            "account",
            &guard,
            doc! { "uses": 1 },
            doc! { "available": false }
        ),
    );
    let winners = [a?, b?].into_iter().flatten().collect::<Vec<_>>();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].get_i32("uses").unwrap(), 1);
    assert!(!winners[0].get_bool("available").unwrap());

    let raw = adapter
        .database()
        .collection::<Document>("accounts")
        .find_one(doc! { "sort": 1 })
        .await?
        .unwrap();
    assert!(matches!(raw.get("user_id"), Some(Bson::ObjectId(_))));
    assert!(!raw.get_bool("available").unwrap());
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn native_mongodb_model_queries_and_atomic_writes() -> Result<(), Box<dyn std::error::Error>>
{
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let mut user = MongoModel::new("user");
    _ = user
        .fields
        .insert("email".to_owned(), MongoField::new("email_addr"));
    user.indexes
        .push(IndexModel::builder().keys(doc! { "email_addr": 1 }).build());
    let mut account = MongoModel::new("account");
    _ = account.fields.insert(
        "owner".to_owned(),
        MongoField {
            references_id: true,
            ..MongoField::new("user_id")
        },
    );
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            use_plural: true,
            ..Default::default()
        },
        [user, account],
    )?;
    let result = run_model_operations(&adapter).await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

async fn list_indexes(collection: &Collection<Document>) -> MongoResult<Vec<IndexModel>> {
    Ok(collection.list_indexes().await?.try_collect().await?)
}

fn index_name(index: &IndexModel) -> Option<&str> {
    index.options.as_ref()?.name.as_deref()
}

struct IndexLog(mpsc::UnboundedSender<String>);

#[derive(Default)]
struct LogMessage(String);

impl Visit for LogMessage {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl<S: Subscriber> Layer<S> for IndexLog {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut message = LogMessage::default();
        event.record(&mut message);
        if message
            .0
            .starts_with("Could not create the unique MongoDB index")
        {
            _ = self.0.send(message.0);
        }
    }
}

async fn run_field_indexes(
    database: &Database,
    events: &mut mpsc::UnboundedReceiver<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let profiles = database.collection::<Document>("profiles");
    _ = profiles
        .create_index(
            IndexModel::builder()
                .keys(doc! { "status": 1 })
                .options(
                    IndexOptions::builder()
                        .name("custom_status".to_owned())
                        .build(),
                )
                .build(),
        )
        .await?;
    let collisions = database.collection::<Document>("collisions");
    _ = collisions
        .insert_many([
            doc! { "claim": "already-used" },
            doc! { "claim": "already-used" },
        ])
        .await?;
    let mut profile = MongoModel::new("profile");
    _ = profile.fields.insert(
        "handle".to_owned(),
        MongoField {
            unique: true,
            optional: true,
            ..MongoField::new("public_handle")
        },
    );
    _ = profile.fields.insert(
        "owner".to_owned(),
        MongoField {
            references_id: true,
            unique: true,
            optional: true,
            ..MongoField::new("owner_id")
        },
    );
    _ = profile.fields.insert(
        "status".to_owned(),
        MongoField {
            indexed: true,
            ..MongoField::new("status")
        },
    );
    _ = profile.fields.insert(
        "lastSeen".to_owned(),
        MongoField {
            indexed: true,
            ..MongoField::new("last_seen")
        },
    );
    profile.indexes.push(
        IndexModel::builder()
            .keys(doc! { "last_seen": 1 })
            .options(
                IndexOptions::builder()
                    .name("declared_recent".to_owned())
                    .build(),
            )
            .build(),
    );
    let mut disabled = MongoModel::new("disabled");
    disabled.disable_migrations = true;
    _ = disabled.fields.insert(
        "label".to_owned(),
        MongoField {
            indexed: true,
            ..MongoField::new("label")
        },
    );
    disabled
        .indexes
        .push(IndexModel::builder().keys(doc! { "fixed": 1 }).build());
    let mut collision = MongoModel::new("collision");
    _ = collision.fields.insert(
        "claim".to_owned(),
        MongoField {
            unique: true,
            ..MongoField::new("claim")
        },
    );
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions {
            use_plural: true,
            ..Default::default()
        },
        [profile, disabled, collision],
    )?;
    let mut models = adapter.operations();
    _ = models
        .create("profile", doc! { "handle": Bson::Null })
        .await?;
    _ = models
        .create("profile", doc! { "handle": Bson::Null })
        .await?;
    _ = models
        .create("profile", doc! { "status": "active" })
        .await?;
    _ = models
        .create("disabled", doc! { "label": "custom", "fixed": 4 })
        .await?;
    _ = models
        .create("collision", doc! { "claim": "still usable" })
        .await?;

    let indexes = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let indexes = list_indexes(&profiles).await?;
            if indexes
                .iter()
                .any(|index| index_name(index) == Some("profiles_public_handle_uidx"))
                && indexes
                    .iter()
                    .any(|index| index_name(index) == Some("profiles_owner_id_uidx"))
            {
                return Ok::<_, MongoError>(indexes);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    let partial = |name| {
        indexes
            .iter()
            .find(|index| index_name(index) == Some(name))
            .and_then(|index| index.options.as_ref())
            .and_then(|options| options.partial_filter_expression.as_ref())
    };
    assert_eq!(
        partial("profiles_public_handle_uidx"),
        Some(&doc! { "public_handle": { "$gte": "" } })
    );
    assert_eq!(
        partial("profiles_owner_id_uidx"),
        Some(&doc! { "owner_id": { "$type": ["string", "objectId", "binData"] } })
    );
    let mut names = indexes.iter().filter_map(index_name).collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "_id_",
            "custom_status",
            "declared_recent",
            "profiles_owner_id_uidx",
            "profiles_public_handle_uidx"
        ]
    );
    assert_eq!(
        list_indexes(&database.collection::<Document>("disableds"))
            .await?
            .iter()
            .filter_map(index_name)
            .collect::<Vec<_>>(),
        ["_id_"]
    );
    assert_eq!(models.count("profile", &[]).await?, 3);
    assert_eq!(models.count("collision", &[]).await?, 3);
    let duplicate_warning = tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await?
        .unwrap();
    assert!(duplicate_warning.contains("collisions_claim_uidx"));
    assert!(duplicate_warning.contains("11000"));
    assert!(!duplicate_warning.contains("already-used"));
    _ = models
        .create("profile", doc! { "handle": "unique" })
        .await?;
    assert!(matches!(
        models.create("profile", doc! { "handle": "unique" }).await,
        Err(MongoError::Driver(_))
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_field_indexes_preserve_optional_values_and_application_indexes()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let (events, mut captured) = mpsc::unbounded_channel();
    let subscriber = tracing_subscriber::registry().with(IndexLog(events));
    let result = run_field_indexes(&database, &mut captured)
        .with_subscriber(subscriber)
        .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_typed_accounts_and_verifications(
    adapter: &MongoAdapter,
) -> Result<(), Box<dyn std::error::Error>> {
    let owner = adapter
        .operations()
        .create("user", doc! { "email": "owner@example.test" })
        .await?;
    let user_id = owner.get_str("id")?.to_owned();
    let mut account = CreateAccount {
        user_id: user_id.clone(),
        account_id: "external".into(),
        provider_id: "fixture".into(),
        access_token: Some("initial".into()),
        refresh_token: None,
        id_token: None,
        access_token_expires_at: None,
        refresh_token_expires_at: None,
        scope: None,
        password: None,
        additional_fields: Default::default(),
    };
    _ = account
        .additional_fields
        .insert("credit".into(), JsValue::Number(12.0));
    let created = adapter.create_account(account.clone()).await?;
    assert_eq!(created.user_id(), user_id);
    assert_eq!(
        created.additional_js_fields()?.get("credit"),
        Some(&JsValue::Number(12.0))
    );
    let refreshed = adapter
        .update_account(
            created.id().as_ref(),
            UpdateAccount {
                provider_token_nulls: [true, false, false],
                ..Default::default()
            },
        )
        .await?;
    assert!(refreshed.access_token().is_none());
    let raw = adapter
        .database()
        .collection::<Document>("account")
        .find_one(doc! { "accountId": "external" })
        .await?
        .unwrap();
    assert!(matches!(raw.get("userId"), Some(Bson::ObjectId(_))));
    assert!(matches!(raw.get("accessToken"), Some(Bson::Null)));
    _ = adapter.create_account(account).await?;
    assert!(matches!(
        adapter.get_account("fixture", &"external".into()).await,
        Err(AuthError::Database(DatabaseError::AmbiguousAccount { .. }))
    ));

    let now = Utc::now();
    let publication = VerificationPublication {
        store_in_database: true,
        secondary_storage: None,
        cache_key: "verification:typed".into(),
    };
    for (value, age) in [("older", 2), ("latest", 1)] {
        let timestamp = now - ChronoDuration::seconds(age);
        _ = adapter
            .create_verification_record(
                VerificationCreation {
                    additional_fields: Default::default(),
                    id: None,
                    identifier: "typed".into(),
                    value: value.into(),
                    created_at: timestamp,
                    updated_at: timestamp,
                    expires_at: now + ChronoDuration::minutes(5),
                },
                publication.clone(),
            )
            .await?;
    }
    assert!(
        adapter
            .consume_verification("typed", "older")
            .await?
            .is_none()
    );
    let (a, b) = tokio::join!(
        adapter.consume_verification("typed", "latest"),
        adapter.consume_verification("typed", "latest"),
    );
    let winners = [a?, b?].into_iter().flatten().collect::<Vec<_>>();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].value, "latest");
    assert!(
        adapter
            .list_verifications_by_identifier("typed", 2, 0)
            .await?
            .is_empty()
    );

    let marker = CreateVerification {
        identifier: "marker".into(),
        value: "seen".into(),
        expires_at: now + ChronoDuration::minutes(5),
    };
    let (a, b) = tokio::join!(
        adapter.reserve_verification(marker.clone()),
        adapter.reserve_verification(marker)
    );
    assert_ne!(a?, b?);
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_typed_core_records_preserve_storage_semantics()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions::default(),
        MongoModel::auth_defaults()
            .into_iter()
            .chain(MongoModel::security_plugin_defaults())
            .chain(MongoModel::organization_defaults())
            .chain(MongoModel::team_defaults())
            .chain([
                MongoModel::device_authorization_default(false),
                MongoModel::api_key_default(),
                MongoModel::organization_role_default(),
            ]),
    )?;
    let result = async {
        run_typed_users(&adapter).await?;
        run_typed_transaction(&adapter).await?;
        run_typed_accounts_and_verifications(&adapter).await?;
        run_typed_sessions(&adapter).await?;
        run_typed_security_records(&adapter).await?;
        run_typed_device_records(&adapter).await?;
        run_typed_api_keys(&adapter).await?;
        run_typed_organization_records(&adapter).await?;
        run_typed_team_records(&adapter).await?;
        // Wait for the default index tasks before dropping the disposable database.
        tokio::time::timeout(Duration::from_secs(10), async {
            for (name, count) in [
                ("user", 2),
                ("session", 3),
                ("account", 2),
                ("verification", 2),
                ("passkey", 3),
                ("twoFactor", 3),
                ("apikey", 4),
                ("organization", 2),
                ("member", 3),
                ("invitation", 3),
                ("team", 2),
                ("teamMember", 4),
                ("organizationRole", 2),
            ] {
                let collection = database.collection::<Document>(name);
                loop {
                    if list_indexes(&collection)
                        .await
                        .is_ok_and(|indexes| indexes.len() == count)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        })
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_sso_provider_fields_and_account_namespace_are_transactional()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let mut definition = MongoModel::sso_provider_default();
    definition.collection = Some("enterprise_provider".into());
    definition.fields.get_mut("providerId").unwrap().name = "provider_key".into();
    let fields = SessionFields(
        [
            (
                "settings".into(),
                FieldConfig::new(serde_json::json!({"type":"json"}))
                    .field_name("settings_text")
                    .transform_output(|value| async move {
                        assert!(value.as_ref().is_none_or(JsValue::is_string));
                        Ok(value)
                    }),
            ),
            (
                "activatedAt".into(),
                FieldConfig::new(serde_json::json!({"type":"date"})).field_name("activated_at"),
            ),
        ]
        .into_iter()
        .collect(),
    );
    let adapter = MongoAdapter::new(
        database.clone(),
        MongoOptions::default(),
        MongoModel::auth_defaults().into_iter().chain([definition]),
    )?
    .with_sso_provider_fields(fields);
    let result = async {
        let user = adapter
            .create_user(CreateUser::new().with_email("enterprise@example.test"))
            .await?;
        let provider = adapter
            .create_sso_provider(SsoProvider {
                id: String::new(),
                provider_id: "mongo-sso".into(),
                issuer: "https://idp.example.test".into(),
                domain: "example.test".into(),
                user_id: Some(user.id.clone()),
                organization_id: None,
                oidc_config: None,
                saml_config: None,
                domain_verified: Some(false),
                additional_fields: serde_json::Map::from_iter([
                    ("settings".into(), serde_json::json!({"mode":"enterprise"})),
                    (
                        "activatedAt".into(),
                        serde_json::json!("2031-02-03T04:05:06.123Z"),
                    ),
                ]),
            })
            .await?;
        assert_eq!(
            provider.additional_fields["settings"],
            serde_json::json!({"mode":"enterprise"})
        );
        assert_eq!(adapter.count_sso_providers_by_user(&user.id).await?, 1);
        assert_eq!(
            adapter.list_sso_providers_by_user(&user.id).await?[0].id,
            provider.id
        );
        let collection = database.collection::<Document>("enterprise_provider");
        let raw = collection
            .find_one(doc! { "provider_key": "mongo-sso" })
            .await?
            .unwrap();
        assert_eq!(raw.get_str("settings_text")?, r#"{"mode":"enterprise"}"#);
        assert!(matches!(raw.get("activated_at"), Some(Bson::DateTime(_))));
        assert!(matches!(raw.get("userId"), Some(Bson::ObjectId(_))));
        assert!(
            !adapter
                .mark_sso_domain_verified(&provider.id, "elsewhere.test")
                .await?
        );
        assert!(
            adapter
                .mark_sso_domain_verified(&provider.id, "example.test")
                .await?
        );

        let provider_in_tx = provider.clone();
        let account_owner = user.id.clone();
        _ = adapter
            .transaction_boxed(Box::new(move |tx| {
                Box::pin(async move {
                    let locked = tx
                        .lock_sso_provider(&provider_in_tx.id, &provider_in_tx.provider_id)
                        .await?
                        .unwrap();
                    assert_eq!(locked.domain_verified, Some(true));
                    let account = tx
                        .create_account(CreateAccount {
                            user_id: account_owner,
                            account_id: "upstream-account".into(),
                            provider_id: locked.provider_id,
                            access_token: None,
                            refresh_token: None,
                            id_token: None,
                            access_token_expires_at: None,
                            refresh_token_expires_at: None,
                            scope: None,
                            password: None,
                            additional_fields: FieldValues::default(),
                        })
                        .await?;
                    Ok(Box::new(account) as alibi::store::BoxedTransactionValue)
                })
            }))
            .await?;
        let changed = adapter
            .update_sso_provider(&provider.id, &provider.provider_id, &|before| {
                let mut provider = before.clone();
                provider.issuer = "https://changed.example.test".into();
                Ok(SsoProviderUpdate {
                    provider,
                    identity_changed: true,
                    authentication_boundary_changed: true,
                    additional_field_changes: Default::default(),
                })
            })
            .await;
        assert!(matches!(changed, Err(ref error) if error.status_code() == 409));
        let current = adapter
            .get_sso_provider(&provider.provider_id)
            .await?
            .unwrap();
        assert_eq!(current.issuer, provider.issuer);
        let stored = collection
            .find_one(doc! { "provider_key": "mongo-sso" })
            .await?
            .unwrap();
        assert!(!stored.contains_key("_alibiSsoProviderWriteFence"));
        assert!(
            adapter
                .delete_sso_provider_and_accounts(&provider.id, &provider.provider_id)
                .await?
        );
        assert!(
            adapter
                .get_sso_provider(&provider.provider_id)
                .await?
                .is_none()
        );
        assert!(
            adapter
                .get_account(&provider.provider_id, &"upstream-account".into())
                .await?
                .is_none()
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_typed_team_records(adapter: &MongoAdapter) -> Result<(), Box<dyn std::error::Error>> {
    let org = adapter
        .create_organization(CreateOrganization::new("Team Space", "team-mongo"))
        .await?;
    let make_team = |name: &str| CreateTeam {
        name: name.into(),
        organization_id: org.id.clone(),
        updated_at: None,
    };
    let team = adapter.create_team(make_team("First")).await?;
    let other = adapter.create_team(make_team("Second")).await?;
    let (a, b) = tokio::join!(
        adapter.add_team_member(&team.id, "admission-a", Some(1.0)),
        adapter.add_team_member(&team.id, "admission-b", Some(1.0)),
    );
    let outcomes = [a?, b?];
    let winner = outcomes
        .iter()
        .find_map(|value| match value {
            AddTeamMemberResult::Added(value) => Some(value),
            _ => None,
        })
        .unwrap();
    assert!(
        outcomes
            .iter()
            .any(|value| matches!(value, AddTeamMemberResult::LimitReached))
    );
    assert_eq!(
        adapter
            .get_team(Some(&org.id), &team.id)
            .await?
            .unwrap()
            .member_count,
        1
    );
    assert!(matches!(
        adapter
            .add_team_member(&team.id, &winner.user_id, Some(0.0))
            .await?,
        AddTeamMemberResult::Existing(_)
    ));
    assert_eq!(
        adapter.list_user_teams(&winner.user_id).await?[0].id,
        team.id
    );

    let member = adapter
        .create_member(CreateMember::new(
            &org.id,
            &winner.user_id,
            "member, analyst",
        ))
        .await?;
    let role = adapter
        .create_organization_role(CreateOrganizationRole {
            organization_id: org.id.clone(),
            role: "analyst".into(),
            permission: OrganizationPermissions::from_iter([(
                "report".into(),
                vec!["read".into()],
            )]),
        })
        .await?;
    assert!(
        adapter
            .has_organization_role_members(&org.id, "analyst")
            .await?
    );
    assert!(
        !adapter
            .has_organization_role_members(&org.id, "analys")
            .await?
    );
    let selector = OrganizationRoleSelector::Id(role.id);
    assert!(
        adapter
            .get_organization_role("elsewhere", &selector)
            .await?
            .is_none()
    );
    let renamed = adapter
        .update_organization_role(
            &org.id,
            &selector,
            UpdateOrganizationRole {
                role: Some("reviewer".into()),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(renamed.role, "reviewer");
    assert_eq!(renamed.permission.as_str(), r#"{"report":["read"]}"#);

    adapter
        .delete_member_with_context(&member.id, &org.id, &winner.user_id, true)
        .await?;
    assert!(
        adapter
            .get_team_member(&team.id, &winner.user_id)
            .await?
            .is_none()
    );
    assert_eq!(
        adapter
            .get_team(Some(&org.id), &team.id)
            .await?
            .unwrap()
            .member_count,
        0
    );
    let mut pending = CreateInvitation::new(
        &org.id,
        "team-target@example.test",
        "member",
        "inviter",
        Utc::now() + ChronoDuration::minutes(10),
    );
    pending.team_id = Some(format!("{},{}", team.id, other.id));
    let pending = adapter.create_invitation(pending).await?;
    assert!(!adapter.delete_team("elsewhere", &team.id).await?);
    assert!(adapter.delete_team(&org.id, &team.id).await?);
    assert_eq!(
        adapter
            .get_invitation_by_id(&pending.id)
            .await?
            .unwrap()
            .team_id,
        Some(other.id)
    );
    assert!(adapter.delete_organization_role(&org.id, &selector).await?);
    Ok(())
}

async fn run_typed_organization_records(
    adapter: &MongoAdapter,
) -> Result<(), Box<dyn std::error::Error>> {
    let user = adapter
        .create_user(CreateUser::new().with_email("org-owner@example.test"))
        .await?;
    let organization = adapter
        .create_organization(
            CreateOrganization::new("Mongo DB", "mongo-db")
                .with_logo("logo")
                .with_metadata(serde_json::json!({"fixture":true})),
        )
        .await?;
    let changed = adapter
        .patch_organization_if_present(
            &organization.id,
            UpdateOrganization {
                logo: Some(None),
                ..Default::default()
            },
        )
        .await?
        .unwrap();
    assert!(changed.logo.is_none());
    assert_eq!(changed.metadata, organization.metadata);
    assert_eq!(
        adapter
            .get_organization_by_slug("mongo-db")
            .await?
            .unwrap()
            .id,
        organization.id
    );
    let owner = adapter
        .create_member(CreateMember::new(&organization.id, &user.id, "owner"))
        .await?;
    _ = adapter
        .create_member(CreateMember::new(
            &organization.id,
            "another-user",
            "member",
        ))
        .await?;
    let raw = adapter
        .database()
        .collection::<Document>("member")
        .find_one(doc! { "role": "owner" })
        .await?
        .unwrap();
    assert!(matches!(raw.get("organizationId"), Some(Bson::ObjectId(_))));
    assert!(matches!(raw.get("userId"), Some(Bson::ObjectId(_))));
    assert_eq!(
        adapter.list_user_organizations(&user.id).await?[0].id,
        organization.id
    );
    let (page, total) = adapter
        .query_organization_members_page(&MemberPageQuery {
            organization_id: organization.id.clone(),
            limit: Some(1.0),
            offset: Some(1.0),
            sort_by: Some("role".into()),
            ..Default::default()
        })
        .await?;
    assert_eq!(total, 2);
    assert_eq!(page[0].id, owner.id);
    assert_eq!(
        adapter.count_organization_owners(&organization.id).await?,
        1
    );

    let expiry = Utc::now() + ChronoDuration::minutes(10);
    let invitation = adapter
        .create_invitation(CreateInvitation::new(
            &organization.id,
            "member@example.test",
            "member",
            &user.id,
            expiry,
        ))
        .await?;
    let expired = adapter
        .create_invitation(CreateInvitation::new(
            &organization.id,
            "expired@example.test",
            "member",
            &user.id,
            expiry - ChronoDuration::minutes(20),
        ))
        .await?;
    assert_eq!(
        adapter
            .pending_invitation_page(&organization.id, None)
            .await?
            .len(),
        2
    );
    assert_eq!(
        adapter
            .count_pending_organization_invitations(&organization.id)
            .await?,
        1
    );
    assert!(
        adapter
            .get_pending_invitation(&organization.id, &expired.email)
            .await?
            .is_none()
    );
    let (a, b) = tokio::join!(
        adapter.update_invitation_status_if_status(
            &invitation.id,
            InvitationStatus::Pending,
            InvitationStatus::Accepted
        ),
        adapter.update_invitation_status_if_status(
            &invitation.id,
            InvitationStatus::Pending,
            InvitationStatus::Rejected
        ),
    );
    assert_ne!(a?.is_some(), b?.is_some());
    adapter.delete_organization(&organization.id).await?;
    assert_eq!(
        adapter.count_organization_members(&organization.id).await?,
        0
    );
    assert!(
        adapter
            .get_invitation_by_id(&invitation.id)
            .await?
            .is_none()
    );
    assert!(
        adapter
            .get_organization_by_id(&organization.id)
            .await?
            .is_none()
    );
    Ok(())
}

async fn run_typed_api_keys(adapter: &MongoAdapter) -> Result<(), Box<dyn std::error::Error>> {
    let input = |hash: &str, remaining, refill_interval, refill_amount| CreateApiKey {
        reference_id: "abcdefabcdefabcdefabcdef".into(),
        config_id: "fixture".into(),
        key_hash: hash.into(),
        name: Some(hash.into()),
        prefix: None,
        start: None,
        expires_at: None,
        remaining,
        rate_limit_enabled: true,
        rate_limit_time_window: Some(60_000.0),
        rate_limit_max: Some(1.0),
        refill_interval,
        refill_amount,
        permissions: None,
        metadata: None,
        enabled: true,
    };
    let observed = adapter
        .create_api_key(input("quota", Some(2.0), None, None))
        .await?;
    let raw = adapter
        .database()
        .collection::<Document>("apikey")
        .find_one(doc! { "key": "quota" })
        .await?
        .unwrap();
    assert!(matches!(raw.get("referenceId"), Some(Bson::String(_))));
    assert!(matches!(raw.get("createdAt"), Some(Bson::DateTime(_))));
    let (a, b) = tokio::join!(
        adapter.consume_api_key_usage_from_snapshot(&observed, true),
        adapter.consume_api_key_usage_from_snapshot(&observed, true),
    );
    let outcomes = [a?, b?];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, ConsumeApiKeyResult::Allowed(_)))
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, ConsumeApiKeyResult::RateLimited { .. }))
            .count(),
        1
    );
    let current = adapter.get_api_key_by_hash("quota").await?.unwrap();
    assert_eq!(current.remaining, Some(0.0));
    assert_eq!(current.request_count, Some(1.0));

    let key = adapter
        .create_api_key(input("refill", Some(0.0), Some(60_000.0), Some(5.0)))
        .await?;
    let old = adapter
        .update_api_key(
            &key.id,
            UpdateApiKey {
                last_refill_at: Some(Some("2000-01-01T00:00:00Z".into())),
                ..Default::default()
            },
        )
        .await?;
    let (a, b) = tokio::join!(
        adapter.consume_api_key_usage_from_snapshot(&old, false),
        adapter.consume_api_key_usage_from_snapshot(&old, false),
    );
    assert!(matches!(a?, ConsumeApiKeyResult::Allowed(_)));
    assert!(matches!(b?, ConsumeApiKeyResult::Allowed(_)));
    assert_eq!(
        adapter.get_api_key_by_id(&key.id).await?.unwrap().remaining,
        Some(3.0)
    );

    let combined = adapter
        .create_api_key(input("combined", Some(1.0), None, None))
        .await?;
    let (a, b) = tokio::join!(
        adapter.consume_api_key_usage(&combined.id, false),
        adapter.consume_api_key_usage(&combined.id, false)
    );
    assert_ne!(
        matches!(a?, ConsumeApiKeyResult::Allowed(_)),
        matches!(b?, ConsumeApiKeyResult::Allowed(_))
    );
    let page = adapter
        .list_api_keys_page(
            &combined.reference_id,
            Some("name"),
            true,
            FindManyLimit::Integer(1),
        )
        .await?
        .unwrap();
    assert_eq!(page[0].name.as_deref(), Some("refill"));
    _ = adapter
        .update_api_key(
            &combined.id,
            UpdateApiKey {
                expires_at: Some(Some("2000-01-01T00:00:00Z".into())),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(adapter.delete_expired_api_keys().await?, 1);
    assert!(adapter.get_api_key_by_id(&combined.id).await?.is_none());
    Ok(())
}

#[tokio::test]
#[ignore = "requires ALIBI_MONGO_URL for a disposable database on a local MongoDB replica set"]
async fn mongodb_wallet_ownership_is_atomic_across_adapters()
-> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("ALIBI_MONGO_URL")?).await?;
    let database = disposable_database(&client);
    let adapter = || {
        MongoAdapter::new(
            database.clone(),
            MongoOptions::default(),
            MongoModel::auth_defaults()
                .into_iter()
                .chain([MongoModel::wallet_address_default()]),
        )
    };
    let result = async {
        let creator = adapter()?;
        let owner = creator
            .create_user(CreateUser::new().with_email("wallet-owner@example.test"))
            .await?;
        let data = |address: &str| CreateWalletAddress::new(&owner.id, address, 1.0);
        let wallet = creator
            .create_wallet_address(data("existing-wallet"))
            .await?;
        assert_eq!(
            creator
                .get_wallet_address("existing-wallet", Some(1.0))
                .await?
                .unwrap()
                .id,
            wallet.id
        );
        assert!(
            creator
                .get_wallet_address("existing-wallet", Some(2.0))
                .await?
                .is_none()
        );
        let raw = database
            .collection::<Document>("user")
            .find_one(doc! { "email": "wallet-owner@example.test" })
            .await?
            .unwrap();
        assert!(!raw.contains_key("_alibiWalletOwnerWriteFence"));
        let deleter = adapter()?;
        let (created, deleted) = tokio::join!(
            creator.create_wallet_address(data("competing-wallet")),
            deleter.delete_user(&owner.id)
        );
        assert!(created.is_ok() || matches!(created, Err(AuthError::UserNotFound)));
        deleted?;
        assert!(
            creator
                .get_wallet_address("existing-wallet", None)
                .await?
                .is_none()
        );
        assert!(
            creator
                .get_wallet_address("competing-wallet", None)
                .await?
                .is_none()
        );
        assert!(matches!(
            creator.create_wallet_address(data("removed-owner")).await,
            Err(AuthError::UserNotFound)
        ));
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    let cleanup = database.drop().await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_typed_device_records(
    adapter: &MongoAdapter,
) -> Result<(), Box<dyn std::error::Error>> {
    let input = CreateDeviceCode {
        device_code: "mongo-device".into(),
        user_code: "MONGO-USER".into(),
        user_id: None,
        expires_at: Utc::now() + ChronoDuration::minutes(10),
        status: "pending".into(),
        last_polled_at: None,
        polling_interval: Some(5),
        client_id: None,
        scope: None,
    };
    let fields = serde_json::Map::from_iter([("tenant".into(), serde_json::json!(["test"]))]);
    let code = adapter
        .create_device_code_with_fields(input.clone(), fields.clone())
        .await?;
    assert_eq!(adapter.device_code_fields(&code.id).await?, fields);
    assert!(matches!(
        adapter.create_device_code(input).await,
        Err(AuthError::Database(DatabaseError::Constraint(_)))
    ));
    let (a, b) = tokio::join!(
        adapter.claim_device_code(&code.id, "owner-a"),
        adapter.claim_device_code(&code.id, "owner-b"),
    );
    assert_ne!(a?, b?);
    assert!(
        adapter
            .update_device_code_if_status(
                &code.id,
                "pending",
                UpdateDeviceCode {
                    status: Some("approved".into()),
                    ..Default::default()
                }
            )
            .await?
    );
    let wrong = serde_json::Map::from_iter([("tenant".into(), serde_json::json!("test"))]);
    assert!(
        adapter
            .consume_device_code(&code.id, "approved", &wrong)
            .await?
            .is_none()
    );
    let (a, b) = tokio::join!(
        adapter.consume_device_code(&code.id, "approved", &fields),
        adapter.consume_device_code(&code.id, "approved", &fields),
    );
    assert_ne!(a?.is_some(), b?.is_some());
    assert!(
        adapter
            .get_device_code_by_user_code("MONGO-USER")
            .await?
            .is_none()
    );
    Ok(())
}

async fn run_typed_security_records(
    adapter: &MongoAdapter,
) -> Result<(), Box<dyn std::error::Error>> {
    let owner = adapter
        .create_user(CreateUser::new().with_email("security-records@example.test"))
        .await?;
    let later = Utc::now() + ChronoDuration::minutes(10);
    let key = adapter
        .create_jwk(CreateJwk {
            id: None,
            public_key: "fixture-public".into(),
            private_key: "fixture-private".into(),
            created_at: later - ChronoDuration::minutes(20),
            expires_at: Some(later - ChronoDuration::minutes(11)),
            alg: Some("EdDSA".into()),
            crv: None,
        })
        .await?;
    assert_eq!(adapter.list_jwks().await?[0].id, key.id);
    assert_eq!(
        adapter
            .get_jwk_by_id(&key.id)
            .await?
            .unwrap()
            .alg
            .as_deref(),
        Some("EdDSA")
    );

    let passkey = adapter
        .create_passkey(CreatePasskey {
            user_id: owner.id.clone(),
            name: JsValue::Undefined,
            credential_id: "mongo-credential".into(),
            public_key: "fixture-public".into(),
            counter: 1,
            device_type: "singleDevice".into(),
            backed_up: false,
            transports: JsValue::Null,
            created_at: JsValue::Date(Utc::now()),
            aaguid: JsValue::Undefined,
        })
        .await?;
    assert!(passkey.name.is_undefined());
    assert_eq!(passkey.transports, JsValue::Null);
    assert!(matches!(passkey.created_at, JsValue::Date(_)));
    assert_eq!(
        adapter
            .get_passkey_by_credential_id("mongo-credential")
            .await?
            .unwrap()
            .user_id,
        owner.id
    );
    let updated = adapter
        .update_passkey_authentication(
            &passkey.id,
            UpdatePasskeyAuthentication {
                counter: 2,
                backed_up: true,
                device_type: "multiDevice".into(),
            },
        )
        .await?
        .unwrap();
    assert_eq!(updated.counter, 2);
    assert!(updated.backed_up);
    adapter.delete_passkey(&passkey.id).await?;
    assert!(adapter.get_passkey_by_id(&passkey.id).await?.is_none());

    let factor = adapter
        .create_two_factor(CreateTwoFactor {
            user_id: owner.id,
            secret: "factor-secret".into(),
            backup_codes: "old-codes".into(),
            ..Default::default()
        })
        .await?;
    let (a, b) = tokio::join!(
        adapter.increment_two_factor_failure(&factor.id),
        adapter.increment_two_factor_failure(&factor.id),
    );
    let mut counts = [
        a?.unwrap().failed_verification_count.unwrap(),
        b?.unwrap().failed_verification_count.unwrap(),
    ];
    counts.sort_by(f64::total_cmp);
    assert_eq!(counts, [1.0, 2.0]);
    assert!(
        adapter
            .set_two_factor_lock_if_count_at_least(&factor.id, 3.0, later)
            .await?
            .is_none()
    );
    assert!(
        adapter
            .set_two_factor_lock_if_count_at_least(&factor.id, 2.0, later)
            .await?
            .is_some()
    );
    assert!(
        adapter
            .clear_expired_two_factor_lock(&factor.id, later - ChronoDuration::seconds(1))
            .await?
            .is_none()
    );
    assert!(
        adapter
            .clear_expired_two_factor_lock(&factor.id, later)
            .await?
            .is_some()
    );
    let (a, b) = tokio::join!(
        adapter.compare_and_swap_two_factor_backup_codes(&factor.id, "old-codes", "first-codes"),
        adapter.compare_and_swap_two_factor_backup_codes(&factor.id, "old-codes", "second-codes"),
    );
    assert_ne!(a?, b?);
    Ok(())
}

async fn run_typed_users(adapter: &MongoAdapter) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = CreateUser::new().with_email("PERSON+fixture@EXAMPLE.TEST");
    input.provider_image = Some(JsValue::Null);
    input.provider_email_verified = Some(JsValue::Number(1.0));
    _ = input
        .additional_fields
        .insert("username".into(), JsValue::Number(9.0));
    let record = adapter.create_user_record(input).await?;
    let user = record.stored();
    assert_eq!(user.email.as_deref(), Some("person+fixture@example.test"));
    assert!(user.email_verified);
    let output = record.raw_snapshot();
    assert_eq!(
        output.values().get("emailVerified"),
        Some(&JsValue::Number(1.0))
    );
    assert_eq!(output.values().get("image"), Some(&JsValue::Null));
    assert!(output.field_is_undefined("name"));
    assert!(matches!(
        output.values().get("createdAt"),
        Some(JsValue::Date(_))
    ));
    assert_eq!(
        adapter
            .get_user_by_email(&"PERSON+FIXTURE@EXAMPLE.TEST".into())
            .await?
            .unwrap()
            .id,
        user.id
    );
    assert_eq!(
        adapter
            .get_user_by_username_value(&JsValue::Number(9.0))
            .await?
            .unwrap()
            .id,
        user.id
    );

    let second = adapter
        .create_user(CreateUser {
            email: Some("second+fixture@example.test".into()),
            email_verified: Some(true),
            ..Default::default()
        })
        .await?;
    let (page, total) = adapter
        .list_users(ListUsersParams {
            search_value: Some("+fixture".into()),
            sort_by: Some("email".into()),
            sort_direction: Some("desc".into()),
            source_limit: Some(1.0),
            source_offset: Some(1.0),
            ..Default::default()
        })
        .await?;
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|user| user.id.as_str()).collect::<Vec<_>>(),
        [user.id.as_str()]
    );
    let (filtered, total) = adapter
        .list_users(ListUsersParams {
            filter_field: Some("emailVerified".into()),
            filter_value: Some("true".into()),
            ..Default::default()
        })
        .await?;
    assert_eq!(total, 1);
    assert_eq!(filtered[0].id, second.id);
    let ids = [user.id.clone(), second.id.clone()];
    assert_eq!(adapter.list_users_by_ids_page(&ids, 1.0).await?.len(), 1);
    assert!(adapter.list_users_by_ids_page(&ids, -1.0).await.is_err());

    let updated = adapter
        .update_user_record(
            &user.id,
            UpdateUser {
                name: Some("Updated".into()),
                phone_number: Some(Some("+12025550183".into())),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(updated.stored().name.as_deref(), Some("Updated"));
    assert_eq!(
        updated.raw_snapshot().values().get("image"),
        Some(&JsValue::Null)
    );
    assert_eq!(
        adapter
            .get_user_by_phone_number("+12025550183")
            .await?
            .unwrap()
            .id,
        user.id
    );
    adapter.delete_user(&user.id).await?;
    assert!(adapter.get_user_by_id(&user.id).await?.is_none());
    Ok(())
}

async fn run_typed_transaction(adapter: &MongoAdapter) -> Result<(), Box<dyn std::error::Error>> {
    let rolled_back = adapter
        .transaction_boxed(Box::new(|tx| {
            Box::pin(async move {
                let user = tx
                    .create_user(CreateUser::new().with_email("rollback@example.test"))
                    .await?;
                let session = tx
                    .create_session(CreateSession {
                        user_id: user.id.clone(),
                        expires_at: Utc::now() + ChronoDuration::minutes(10),
                        token: Some("rolled-back-session".into()),
                        ip_address: None,
                        user_agent: None,
                        impersonated_by: None,
                        active_organization_id: None,
                        active_team_id: None,
                        additional_fields: FieldValues::default(),
                    })
                    .await?;
                assert_eq!(tx.get_user_sessions(&user.id).await?[0].id, session.id);
                Err(AuthError::bad_request("roll back typed MongoDB work"))
            })
        }))
        .await;
    assert!(
        matches!(rolled_back, Err(AuthError::BadRequest(message)) if message == "roll back typed MongoDB work")
    );
    assert!(
        adapter
            .get_user_by_email(&"rollback@example.test".into())
            .await?
            .is_none()
    );
    assert!(adapter.get_session("rolled-back-session").await?.is_none());

    let user = adapter
        .transaction_boxed(Box::new(|tx| {
            Box::pin(async move {
                let user = tx
                    .create_user(CreateUser::new().with_email("commit@example.test"))
                    .await?;
                let updated = tx
                    .update_user(
                        &user.id,
                        UpdateUser {
                            name: Some("Committed".into()),
                            ..Default::default()
                        },
                    )
                    .await?;
                let value: alibi::store::BoxedTransactionValue = Box::new(updated.id);
                Ok(value)
            })
        }))
        .await?;
    let id = user
        .downcast::<String>()
        .map_err(|_| "unexpected typed transaction payload")?;
    assert_eq!(
        adapter.get_user_by_id(&id).await?.unwrap().name.as_deref(),
        Some("Committed")
    );
    Ok(())
}

async fn run_typed_sessions(adapter: &MongoAdapter) -> Result<(), Box<dyn std::error::Error>> {
    let owner = adapter
        .operations()
        .create("user", doc! { "email": "session-owner@example.test" })
        .await?;
    let user_id = owner.get_str("id")?.to_owned();
    let now = Utc::now();
    let active_expiry = now + ChronoDuration::hours(1);
    let input = |token: &str, expires_at| CreateSession {
        token: Some(token.to_owned()),
        user_id: user_id.clone(),
        expires_at,
        ip_address: None,
        user_agent: None,
        impersonated_by: None,
        active_organization_id: None,
        active_team_id: None,
        additional_fields: FieldValues::default(),
    };
    let active = adapter
        .create_session(input("stored-active", active_expiry))
        .await?;
    _ = adapter
        .create_session(input("stored-expired", now - ChronoDuration::hours(1)))
        .await?;
    let cache_only = adapter
        .prepare_secondary_session_creation(input("cache-only", active_expiry), false)
        .await?;
    assert_eq!(cache_only.user_id, user_id);
    assert!(adapter.get_session(&cache_only.token).await?.is_none());
    let (cached, fields) = adapter
        .prepare_secondary_session_update(cache_only, Some(now), FieldValues::default())
        .await?
        .unwrap();
    let cache_token = cached.token.clone();
    let cached = adapter
        .complete_secondary_session_update(&cache_token, cached, Some(now), fields, false)
        .await?
        .unwrap();
    assert_eq!(cached.expires_at.timestamp_millis(), now.timestamp_millis());
    assert!(adapter.get_session(&cache_token).await?.is_none());
    assert_eq!(
        adapter.get_session_by_id(&active.id).await?.unwrap(),
        active
    );

    let raw = adapter
        .database()
        .collection::<Document>("session")
        .find_one(doc! { "token": "stored-active" })
        .await?
        .unwrap();
    assert!(matches!(raw.get("userId"), Some(Bson::ObjectId(_))));
    assert!(matches!(raw.get("expiresAt"), Some(Bson::DateTime(_))));
    assert_eq!(raw.get_str("ipAddress")?, "");
    let matches = adapter
        .get_sessions_by_tokens(&[
            active.token.clone(),
            active.token.clone(),
            "stored-expired".into(),
        ])
        .await?;
    assert_eq!(matches.len(), 2);
    let live = adapter
        .find_user_sessions_page(&user_id, Some(now), FindManyLimit::Number(1.0))
        .await?;
    assert_eq!(live, [active.clone()]);

    let mut fields = FieldValues::default();
    _ = fields.insert("label".into(), JsValue::String("refreshed".into()));
    let newer = now + ChronoDuration::hours(2);
    let (staged, staged_fields) = adapter
        .prepare_secondary_session_update(active.clone(), Some(newer), fields)
        .await?
        .unwrap();
    assert_eq!(
        staged.extension_fields.get("label"),
        Some(&JsValue::String("refreshed".into()))
    );
    assert_eq!(adapter.get_session(&active.token).await?.unwrap(), active);
    let renewed = adapter
        .complete_secondary_session_update(&active.token, staged, Some(newer), staged_fields, true)
        .await?
        .unwrap();
    assert_eq!(
        renewed.expires_at.timestamp_millis(),
        newer.timestamp_millis()
    );
    assert_eq!(
        renewed.extension_fields.get("label"),
        Some(&JsValue::String("refreshed".into()))
    );
    _ = adapter
        .update_session_active_organization(&active.token, Some("organization"))
        .await?;
    _ = adapter
        .update_session_active_team(&active.token, Some("team"))
        .await?;
    let cleared = adapter
        .update_session_active_team(&active.token, None)
        .await?;
    assert_eq!(
        cleared.active_organization_id.as_deref(),
        Some("organization")
    );
    assert!(cleared.active_team_id.is_none());
    assert_eq!(
        cleared.extension_fields.get("activeTeamId"),
        Some(&JsValue::Null)
    );

    let (first, second) = tokio::join!(
        adapter.end_session_preserving(&active.token),
        adapter.end_session_preserving(&active.token),
    );
    assert_ne!(first?, second?);
    assert!(adapter.get_session(&active.token).await?.is_some());
    assert!(
        adapter
            .find_user_sessions(&user_id, Some(Utc::now()), 10)
            .await?
            .is_empty()
    );
    adapter.delete_user_sessions(&user_id).await?;
    assert!(
        adapter
            .refresh_session(&active.token, newer)
            .await?
            .is_none()
    );
    Ok(())
}
