mod bindings;
mod groups;
mod projection;
mod resources;
mod users;

use super::{bson_date, date, decode_record, text};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoOperations, MongoPredicate, MongoQuery, MongoResult, MongoSort,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::store::scim::{
    CreateScimManagedConnection, DecommissionScimManagedConnection, RevokeScimManagedCredential,
    RotateScimManagedCredential, ScimConnectionBinding, ScimGroupMemberships, ScimGroupPage,
    ScimGroupRecord, ScimIdentityTombstone, ScimManagedConnection, ScimManagedConnectionEventPage,
    ScimManagedConnectionEventQuery, ScimManagedConnectionState, ScimManagedCreation,
    ScimManagedCredential, ScimManagedStore, ScimProjectionCandidate, ScimUserPage, ScimUserRecord,
    scim_creation_conflict, scim_managed_conflict,
};
use alibi_core::{AuthError, AuthResult};
use chrono::{DateTime, Utc};
use std::collections::HashSet;

const CONNECTION: &str = "scimManagedConnection";
const CREDENTIAL: &str = "scimManagedCredential";
const EVENT: &str = "scimManagedConnectionEvent";
const CONNECTION_REF: &str = "connectionRecordId";
const MANAGED_LIST_LIMIT: f64 = 2_147_483_647.0;
const ACTIVE_SCAN_LIMIT: f64 = 101.0;

// Domain rejections are decided before any write. Driver errors still reach
// the MongoDB callback runner so it can abort and retry transient failures.
type MutationResult<T> = MongoResult<AuthResult<Option<T>>>;

fn missing_connection() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "Managed SCIM connection not found".into(),
    }
}

fn revision(row: &Document) -> MongoResult<i64> {
    match row.get("revision") {
        Some(Bson::Int32(revision)) => Ok(i64::from(*revision)),
        Some(Bson::Int64(revision)) => Ok(*revision),
        Some(Bson::Double(revision))
            if revision.fract() == 0.0
                && *revision >= 0.0
                && *revision <= 9_007_199_254_740_991.0 =>
        {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "The guard verifies an exact in-range integer"
            )]
            let revision = *revision as i64;
            Ok(revision)
        }
        _ => Err(MongoError::InvalidField("revision".into())),
    }
}

fn connection_filter(id: &str, domain: &str) -> [MongoPredicate; 2] {
    [
        MongoPredicate::equal("connectionId", id),
        MongoPredicate::equal("provisioningDomainId", domain),
    ]
}

impl MongoOperations<'_> {
    async fn scim_find(
        &mut self,
        model: &str,
        filter: &[MongoPredicate],
    ) -> MongoResult<Option<Document>> {
        self.find_one(
            model,
            MongoQuery {
                filter,
                ..MongoQuery::default()
            },
        )
        .await
    }

    async fn scim_event(
        &mut self,
        id: &str,
        sequence: i64,
        kind: &str,
        actor: &str,
        credential: Option<&str>,
        created: DateTime<Utc>,
    ) -> MongoResult<()> {
        let mut event = doc! {
            CONNECTION_REF: id, "eventKey": format!("{id}:{sequence}"), "sequence": sequence,
            "type": kind, "actorId": actor, "createdAt": bson_date(created),
        };
        if let Some(credential) = credential {
            _ = event.insert("credentialId", credential);
        }
        _ = self.create(EVENT, event).await?;
        Ok(())
    }

    async fn scim_create_connection(
        &mut self,
        data: &CreateScimManagedConnection,
    ) -> MongoResult<Option<(Document, Document)>> {
        let request = [MongoPredicate::equal(
            "creationRequestId",
            data.creation_request_id.as_str(),
        )];
        if self.scim_find(CONNECTION, &request).await?.is_some() {
            return Ok(None);
        }
        let created = bson_date(data.created_at);
        let connection = self
            .create(
                CONNECTION,
                doc! {
                    "creationRequestId": &data.creation_request_id,
                    "connectionId": &data.connection_id,
                    "provisioningDomainId": &data.provisioning_domain_id,
                    "status": "active",
                    "revision": 2,
                    "createdAt": created,
                    "createdBy": &data.actor_id,
                },
            )
            .await?;
        let physical_id = text(&connection, "id")?;
        let credential = self
            .create(
                CREDENTIAL,
                doc! {
                    CONNECTION_REF: &physical_id,
                    "credentialId": &data.credential_id,
                    "tokenDigest": &data.token_digest,
                    "hashVersion": "v1",
                    "activeSlotKey": format!("{physical_id}:active:0"),
                    "status": "active",
                    "serializedScopes": &data.serialized_scopes,
                    "expiresAt": bson_date(data.expires_at),
                    "createdAt": created,
                    "createdBy": &data.actor_id,
                },
            )
            .await?;
        for (sequence, kind, credential_id) in [
            (1, "connection.created", None),
            (2, "credential.issued", Some(data.credential_id.as_str())),
        ] {
            self.scim_event(
                &physical_id,
                sequence,
                kind,
                &data.actor_id,
                credential_id,
                data.created_at,
            )
            .await?;
        }
        Ok(Some((connection, credential)))
    }

    async fn fence_scim_connection_revision(
        &mut self,
        connection: &Document,
        patch: Document,
    ) -> MongoResult<Option<Document>> {
        let id = text(connection, "id")?;
        let sequence = revision(connection)?;
        if sequence >= 9_007_199_254_740_991 {
            return Err(MongoError::InvalidField("revision".into()));
        }
        self.increment_one(
            CONNECTION,
            &[
                MongoPredicate::equal("id", id),
                MongoPredicate::equal("status", text(connection, "status")?),
                MongoPredicate::equal("revision", sequence),
            ],
            doc! { "revision": 1 },
            patch,
        )
        .await
    }

    async fn scim_active_credentials(
        &mut self,
        id: &str,
        limit: f64,
    ) -> MongoResult<Vec<Document>> {
        self.find_many(
            CREDENTIAL,
            MongoQuery {
                filter: &[
                    MongoPredicate::equal(CONNECTION_REF, id),
                    MongoPredicate::equal("status", "active"),
                ],
                limit: Some(limit),
                ..MongoQuery::default()
            },
        )
        .await
    }

    async fn deactivate_scim_credential(
        &mut self,
        credential: &Document,
        status: &str,
        mut patch: Document,
    ) -> MongoResult<()> {
        let id = text(credential, "id")?;
        let credential_id = text(credential, "credentialId")?;
        patch.extend(
            doc! { "status": status, "activeSlotKey": format!("{credential_id}:inactive") },
        );
        if self
            .update(
                CREDENTIAL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", "active"),
                    MongoPredicate::equal("activeSlotKey", text(credential, "activeSlotKey")?),
                ],
                patch,
            )
            .await?
            .is_none()
        {
            return Err(MongoError::InvalidField("activeSlotKey".into()));
        }
        Ok(())
    }

    async fn scim_rotate_credential(
        &mut self,
        data: &RotateScimManagedCredential,
    ) -> MutationResult<(Document, Document)> {
        let Some(connection) = self
            .scim_find(
                CONNECTION,
                &connection_filter(&data.connection_id, &data.provisioning_domain_id),
            )
            .await?
        else {
            return Ok(Err(missing_connection()));
        };
        if text(&connection, "status")? != "active" {
            return Ok(Err(scim_managed_conflict(
                "Managed SCIM connection is not active",
            )));
        }
        let id = text(&connection, "id")?;
        let mut slots = HashSet::new();
        let mut expired = Vec::new();
        for credential in self.scim_active_credentials(&id, ACTIVE_SCAN_LIMIT).await? {
            if date(&credential, "expiresAt")?.timestamp_millis()
                <= data.created_at.timestamp_millis()
            {
                expired.push(credential);
            } else {
                _ = slots.insert(text(&credential, "activeSlotKey")?);
            }
        }
        let slot_key = (0..data.max_active_credentials)
            .map(|slot| format!("{id}:active:{slot}"))
            .find(|key| !slots.contains(key));
        let Some(slot_key) = slot_key.filter(|_| slots.len() < data.max_active_credentials) else {
            return Ok(Err(scim_managed_conflict(
                "Managed SCIM connection has the maximum number of active credentials",
            )));
        };
        let Some(connection) = self
            .fence_scim_connection_revision(&connection, Document::new())
            .await?
        else {
            return Ok(Ok(None));
        };
        for credential in expired {
            self.deactivate_scim_credential(&credential, "expired", Document::new())
                .await?;
        }
        let credential = self.create(CREDENTIAL, doc! {
            CONNECTION_REF: &id, "credentialId": &data.credential_id, "tokenDigest": &data.token_digest,
            "hashVersion": "v1", "activeSlotKey": slot_key, "status": "active",
            "serializedScopes": &data.serialized_scopes, "expiresAt": bson_date(data.expires_at),
            "createdAt": bson_date(data.created_at), "createdBy": &data.actor_id,
        }).await?;
        self.scim_event(
            &id,
            revision(&connection)?,
            "credential.rotated",
            &data.actor_id,
            Some(&data.credential_id),
            data.created_at,
        )
        .await?;
        Ok(Ok(Some((connection, credential))))
    }

    async fn scim_revoke_credential(
        &mut self,
        data: &RevokeScimManagedCredential,
    ) -> MutationResult<Document> {
        let Some(connection) = self
            .scim_find(
                CONNECTION,
                &connection_filter(&data.connection_id, &data.provisioning_domain_id),
            )
            .await?
        else {
            return Ok(Err(missing_connection()));
        };
        let id = text(&connection, "id")?;
        let Some(credential) = self
            .scim_find(
                CREDENTIAL,
                &[
                    MongoPredicate::equal(CONNECTION_REF, id.as_str()),
                    MongoPredicate::equal("credentialId", data.credential_id.as_str()),
                ],
            )
            .await?
        else {
            return Ok(Err(missing_connection()));
        };
        let status = text(&credential, "status")?;
        if status == "revoked" {
            return Ok(Ok(Some(connection)));
        }
        if status != "active" || text(&connection, "status")? != "active" {
            return Ok(Err(scim_managed_conflict(
                "Managed SCIM credential is not active",
            )));
        }
        let Some(connection) = self
            .fence_scim_connection_revision(&connection, Document::new())
            .await?
        else {
            return Ok(Ok(None));
        };
        let now = Utc::now();
        self.deactivate_scim_credential(
            &credential,
            "revoked",
            doc! { "revokedAt": bson_date(now), "revokedBy": &data.actor_id },
        )
        .await?;
        self.scim_event(
            &id,
            revision(&connection)?,
            "credential.revoked",
            &data.actor_id,
            Some(&data.credential_id),
            now,
        )
        .await?;
        Ok(Ok(Some(connection)))
    }

    async fn scim_decommission_connection(
        &mut self,
        data: &DecommissionScimManagedConnection,
        complete: bool,
    ) -> MutationResult<Document> {
        let Some(connection) = self
            .scim_find(
                CONNECTION,
                &connection_filter(&data.connection_id, &data.provisioning_domain_id),
            )
            .await?
        else {
            return Ok(Err(missing_connection()));
        };
        let status = text(&connection, "status")?;
        if status == "decommissioned" || (!complete && status == "decommissioning") {
            return Ok(Ok(Some(connection)));
        }
        if complete && status != "decommissioning" {
            return Ok(Err(scim_managed_conflict(
                "Managed SCIM connection did not begin decommissioning",
            )));
        }
        if !complete && status != "active" {
            return Ok(Ok(None));
        }
        let now = Utc::now();
        let (patch, event) = if complete {
            (
                doc! { "status": "decommissioned", "decommissionedAt": bson_date(now), "decommissionedBy": &data.actor_id },
                "connection.decommissioned",
            )
        } else {
            (
                doc! { "status": "decommissioning", "decommissionStartedAt": bson_date(now), "decommissionStartedBy": &data.actor_id },
                "connection.decommissioning",
            )
        };
        let Some(connection) = self
            .fence_scim_connection_revision(&connection, patch)
            .await?
        else {
            return Ok(Ok(None));
        };
        let id = text(&connection, "id")?;
        if !complete {
            for credential in self.scim_active_credentials(&id, 100.0).await? {
                self.deactivate_scim_credential(
                    &credential,
                    "decommissioned",
                    doc! { "decommissionedAt": bson_date(now) },
                )
                .await?;
            }
        }
        self.scim_event(
            &id,
            revision(&connection)?,
            event,
            &data.actor_id,
            None,
            now,
        )
        .await?;
        Ok(Ok(Some(connection)))
    }
}

impl MongoAdapter {
    fn validate_scim_mutation(&self) -> AuthResult<()> {
        if !self.options.transactions {
            return Err(AuthError::config(
                "Managed SCIM mutations require MongoDB transactions",
            ));
        }
        for model in [CONNECTION, CREDENTIAL, EVENT] {
            _ = self.model(model)?;
        }
        Ok(())
    }

    async fn scim_connection(
        &self,
        id: &str,
        domain: &str,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.operations()
            .scim_find(CONNECTION, &connection_filter(id, domain))
            .await?
            .map(decode_record)
            .transpose()
    }
}

#[async_trait::async_trait]
impl ScimManagedStore for MongoAdapter {
    fn supports_scim_transactions(&self) -> bool {
        self.options.transactions
            && [
                bindings::MODEL,
                resources::USER,
                resources::GROUP,
                resources::MEMBER,
                resources::SUBJECT,
                resources::TOMBSTONE,
                projection::GRANT,
            ]
            .into_iter()
            .all(|model| self.models.contains_key(model))
    }

    async fn scim_user_domain_stable(&self, connection: &str, domain: &str) -> AuthResult<bool> {
        self.operations()
            .scim_domain_stable(resources::USER, connection, domain)
            .await
    }

    async fn scim_group_domain_stable(&self, connection: &str, domain: &str) -> AuthResult<bool> {
        self.operations()
            .scim_domain_stable(resources::GROUP, connection, domain)
            .await
    }

    async fn list_scim_users(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimUserPage> {
        let (total_results, users) = self
            .operations()
            .scim_resource_page(resources::USER, connection, filters, offset, count)
            .await?;
        Ok(ScimUserPage {
            total_results,
            users,
        })
    }

    async fn list_scim_groups(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimGroupPage> {
        let (total_results, groups) = self
            .operations()
            .scim_resource_page(resources::GROUP, connection, filters, offset, count)
            .await?;
        Ok(ScimGroupPage {
            total_results,
            groups,
        })
    }

    async fn get_scim_user(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<ScimUserRecord>> {
        self.operations()
            .scim_resource(resources::USER, id, connection)
            .await
    }

    async fn get_scim_group(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<ScimGroupRecord>> {
        self.operations()
            .scim_resource(resources::GROUP, id, connection)
            .await
    }

    async fn scim_group_members(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<ScimGroupMemberships> {
        self.operations()
            .read_scim_group_members(id, connection)
            .await
    }

    async fn find_scim_identity_tombstone(
        &self,
        connection: &str,
        key: &str,
    ) -> AuthResult<Option<ScimIdentityTombstone>> {
        self.operations()
            .scim_find(
                resources::TOMBSTONE,
                &[
                    MongoPredicate::equal("connectionId", connection),
                    MongoPredicate::equal("externalIdKey", key),
                ],
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn scim_profile_source(&self, user: &str) -> AuthResult<Option<String>> {
        // Core authentication consults this even when no SCIM plugin is installed.
        if !self.models.contains_key(resources::SUBJECT) {
            return Ok(None);
        }
        self.operations().read_scim_profile_source(user).await
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        self.operations()
            .read_scim_projection_candidates(domain, cursor)
            .await
    }

    async fn active_scim_connection_binding(
        &self,
        id: &str,
        domain: &str,
        key: &str,
    ) -> AuthResult<ScimConnectionBinding> {
        self.ensure_scim_binding(id, Some(domain), key, false).await
    }

    async fn terminal_scim_connection_binding(
        &self,
        id: &str,
        domain: Option<&str>,
        key: &str,
    ) -> AuthResult<ScimConnectionBinding> {
        self.ensure_scim_binding(id, domain, key, true).await
    }

    async fn acquire_scim_decommission_lease(
        &self,
        binding: ScimConnectionBinding,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        self.operations().acquire_scim_lease(binding).await
    }

    async fn release_scim_decommission_lease(&self, id: &str, lease: &str) -> AuthResult<()> {
        self.operations().release_scim_lease(id, lease).await
    }

    async fn create_scim_managed_connection(
        &self,
        data: CreateScimManagedConnection,
    ) -> AuthResult<ScimManagedCreation> {
        self.validate_scim_mutation()?;
        let (connection, credential) = match self
            .transaction(|mut operations| {
                let data = data.clone();
                Box::pin(async move { operations.scim_create_connection(&data).await })
            })
            .await
        {
            Ok(Some(created)) => created,
            Ok(None) => return Err(scim_creation_conflict()),
            Err(error) => {
                let error = AuthError::from(error);
                if error.is_unique_violation()
                    && self
                        .operations()
                        .scim_find(
                            CONNECTION,
                            &[MongoPredicate::equal(
                                "creationRequestId",
                                data.creation_request_id.as_str(),
                            )],
                        )
                        .await?
                        .is_some()
                {
                    return Err(scim_creation_conflict());
                }
                return Err(error);
            }
        };
        Ok(ScimManagedCreation {
            connection: decode_record(connection)?,
            credential: decode_record(credential)?,
        })
    }

    async fn rotate_scim_managed_credential(
        &self,
        data: RotateScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedCreation>> {
        self.validate_scim_mutation()?;
        self.transaction(|mut operations| {
            let data = data.clone();
            Box::pin(async move { operations.scim_rotate_credential(&data).await })
        })
        .await??
        .map(|(connection, credential)| {
            Ok(ScimManagedCreation {
                connection: decode_record(connection)?,
                credential: decode_record(credential)?,
            })
        })
        .transpose()
    }

    async fn revoke_scim_managed_credential(
        &self,
        data: RevokeScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.validate_scim_mutation()?;
        self.transaction(|mut operations| {
            let data = data.clone();
            Box::pin(async move { operations.scim_revoke_credential(&data).await })
        })
        .await??
        .map(decode_record)
        .transpose()
    }

    async fn decommission_scim_managed_connection(
        &self,
        data: DecommissionScimManagedConnection,
        complete: bool,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.validate_scim_mutation()?;
        self.transaction(|mut operations| {
            let data = data.clone();
            Box::pin(async move {
                operations
                    .scim_decommission_connection(&data, complete)
                    .await
            })
        })
        .await??
        .map(decode_record)
        .transpose()
    }

    async fn find_scim_managed_credential(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedCredential>> {
        self.operations()
            .scim_find(CREDENTIAL, &[MongoPredicate::equal("credentialId", id)])
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn find_scim_active_managed_connection(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.operations()
            .scim_find(
                CONNECTION,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", "active"),
                ],
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn record_scim_credential_use(
        &self,
        id: &str,
        previous: Option<DateTime<Utc>>,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let previous = previous.map_or(Bson::Null, |value| Bson::DateTime(bson_date(value)));
        _ = self
            .operations()
            .update(
                CREDENTIAL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", "active"),
                    MongoPredicate::equal("lastUsedAt", previous),
                ],
                doc! { "lastUsedAt": bson_date(at) },
            )
            .await?;
        Ok(())
    }

    async fn get_scim_managed_connection(
        &self,
        id: &str,
        domain: &str,
    ) -> AuthResult<Option<ScimManagedConnectionState>> {
        let Some(connection) = self.scim_connection(id, domain).await? else {
            return Ok(None);
        };
        let credentials = self
            .operations()
            .find_many(
                CREDENTIAL,
                MongoQuery {
                    filter: &[MongoPredicate::equal(
                        CONNECTION_REF,
                        connection.id.as_str(),
                    )],
                    sort: Some(MongoSort {
                        field: "createdAt",
                        descending: true,
                    }),
                    limit: Some(MANAGED_LIST_LIMIT),
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_record)
            .collect::<AuthResult<_>>()?;
        Ok(Some(ScimManagedConnectionState {
            connection,
            credentials,
        }))
    }

    async fn list_scim_managed_connections(
        &self,
        domain: &str,
    ) -> AuthResult<Vec<ScimManagedConnection>> {
        self.operations()
            .find_many(
                CONNECTION,
                MongoQuery {
                    filter: &[MongoPredicate::equal("provisioningDomainId", domain)],
                    sort: Some(MongoSort {
                        field: "createdAt",
                        descending: true,
                    }),
                    limit: Some(MANAGED_LIST_LIMIT),
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_record)
            .collect()
    }

    async fn list_scim_managed_connection_events(
        &self,
        id: &str,
        domain: &str,
        page: ScimManagedConnectionEventQuery,
    ) -> AuthResult<Option<ScimManagedConnectionEventPage>> {
        let limit =
            usize::try_from(page.limit).map_err(|error| AuthError::internal(error.to_string()))?;
        let offset =
            usize::try_from(page.offset).map_err(|error| AuthError::internal(error.to_string()))?;
        let Some(connection) = self.scim_connection(id, domain).await? else {
            return Ok(None);
        };
        let filter = [MongoPredicate::equal(CONNECTION_REF, connection.id)];
        let mut operations = self.operations();
        let total = i64::try_from(operations.count(EVENT, &filter).await?)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let events = if limit == 0 {
            Vec::new()
        } else {
            operations
                .find_many(
                    EVENT,
                    MongoQuery {
                        filter: &filter,
                        sort: Some(MongoSort {
                            field: "sequence",
                            descending: page.descending,
                        }),
                        limit: Some(FindManyLimit::Integer(limit).as_number()),
                        offset: Some(FindManyLimit::Integer(offset).as_number()),
                        ..MongoQuery::default()
                    },
                )
                .await?
                .into_iter()
                .map(decode_record)
                .collect::<AuthResult<_>>()?
        };
        Ok(Some(ScimManagedConnectionEventPage { events, total }))
    }
}
