use super::{
    MssqlStore, filter, first, relation,
    values::{
        Bindings, id, iso, optional_integer, optional_text, optional_timestamp, required, timestamp,
    },
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row};
use alibi_core::{
    AuthError, AuthResult, DatabaseError,
    store::scim::{
        CreateScimManagedConnection, DecommissionScimManagedConnection,
        RevokeScimManagedCredential, RotateScimManagedCredential, ScimManagedConnection,
        ScimManagedConnectionEvent, ScimManagedConnectionEventPage,
        ScimManagedConnectionEventQuery, ScimManagedConnectionState, ScimManagedCreation,
        ScimManagedCredential, scim_creation_conflict, scim_managed_conflict,
    },
};
use chrono::{DateTime, Utc};
use std::collections::HashSet;

const CONNECTION: MssqlRelation<'_> = relation("scimManagedConnection");
const CREDENTIAL: MssqlRelation<'_> = relation("scimManagedCredential");
const EVENT: MssqlRelation<'_> = relation("scimManagedConnectionEvent");
const CONNECTION_REF: &str = "connectionRecordId";
const ACTIVE: &str = "active";

fn text(row: &Row, column: &str) -> AuthResult<String> {
    Ok(required::<&str>(row, column)?.to_owned())
}

pub(super) fn integer(row: &Row, column: &str) -> AuthResult<i64> {
    optional_integer(row, column)?
        .ok_or_else(|| DatabaseError::Query(format!("SQL Server SCIM row omitted {column}")).into())
}

fn decode_connection(row: Row) -> AuthResult<ScimManagedConnection> {
    Ok(ScimManagedConnection {
        id: id(&row, "id")?,
        creation_request_id: text(&row, "creationRequestId")?,
        connection_id: text(&row, "connectionId")?,
        provisioning_domain_id: text(&row, "provisioningDomainId")?,
        status: text(&row, "status")?,
        revision: integer(&row, "revision")?,
        created_at: timestamp(&row, "createdAt")?,
        created_by: text(&row, "createdBy")?,
        decommission_started_at: optional_timestamp(&row, "decommissionStartedAt")?,
        decommission_started_by: optional_text(&row, "decommissionStartedBy")?,
        decommissioned_at: optional_timestamp(&row, "decommissionedAt")?,
        decommissioned_by: optional_text(&row, "decommissionedBy")?,
    })
}

fn decode_credential(row: Row) -> AuthResult<ScimManagedCredential> {
    Ok(ScimManagedCredential {
        id: id(&row, "id")?,
        connection_record_id: id(&row, CONNECTION_REF)?,
        credential_id: text(&row, "credentialId")?,
        token_digest: text(&row, "tokenDigest")?,
        hash_version: text(&row, "hashVersion")?,
        active_slot_key: text(&row, "activeSlotKey")?,
        status: text(&row, "status")?,
        serialized_scopes: text(&row, "serializedScopes")?,
        expires_at: timestamp(&row, "expiresAt")?,
        created_at: timestamp(&row, "createdAt")?,
        created_by: text(&row, "createdBy")?,
        last_used_at: optional_timestamp(&row, "lastUsedAt")?,
        revoked_at: optional_timestamp(&row, "revokedAt")?,
        revoked_by: optional_text(&row, "revokedBy")?,
        decommissioned_at: optional_timestamp(&row, "decommissionedAt")?,
    })
}

fn decode_event(row: Row) -> AuthResult<ScimManagedConnectionEvent> {
    Ok(ScimManagedConnectionEvent {
        sequence: integer(&row, "sequence")?,
        kind: text(&row, "type")?,
        actor_id: text(&row, "actorId")?,
        credential_id: optional_text(&row, "credentialId")?,
        created_at: timestamp(&row, "createdAt")?,
    })
}

fn connection_scope<'a>(id: &'a &str, domain: &'a &str) -> [(&'static str, Compare<'a>); 2] {
    [
        ("connectionId", Compare::Equal(id)),
        ("provisioningDomainId", Compare::Equal(domain)),
    ]
}

fn missing_connection() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "Managed SCIM connection not found".into(),
    }
}

async fn connection_on(
    connection: &mut MssqlConnection,
    id: &str,
    domain: &str,
) -> AuthResult<Option<ScimManagedConnection>> {
    first(CONNECTION, connection, &connection_scope(&id, &domain))
        .await?
        .map(decode_connection)
        .transpose()
}

async fn locked_connection(
    connection: &mut MssqlConnection,
    id: &str,
    domain: &str,
) -> AuthResult<ScimManagedConnection> {
    let scope = connection_scope(&id, &domain);
    CONNECTION
        .first_for_update(connection, filter(&scope))
        .await?
        .map(decode_connection)
        .transpose()?
        .ok_or_else(missing_connection)
}

async fn advance_revision(
    connection: &mut MssqlConnection,
    current: &ScimManagedConnection,
    patch: &Bindings,
) -> AuthResult<Option<ScimManagedConnection>> {
    let scope = [
        ("id", Compare::Equal(&current.id)),
        ("status", Compare::Equal(&current.status)),
        ("revision", Compare::Equal(&current.revision)),
    ];
    CONNECTION
        .increment_one(
            connection,
            filter(&scope),
            &patch.parameters(),
            &[("revision", &1_i32)],
        )
        .await?
        .map(decode_connection)
        .transpose()
}

async fn active_credentials(
    connection: &mut MssqlConnection,
    id: &str,
    limit: i64,
) -> AuthResult<Vec<ScimManagedCredential>> {
    let scope = [
        (CONNECTION_REF, Compare::Equal(&id)),
        ("status", Compare::Equal(&ACTIVE)),
    ];
    CREDENTIAL
        .find_many(connection, &[], filter(&scope), None, Some(limit), None)
        .await?
        .into_iter()
        .map(decode_credential)
        .collect()
}

async fn deactivate_credential(
    connection: &mut MssqlConnection,
    credential: &ScimManagedCredential,
    status: &str,
    mut patch: Bindings,
) -> AuthResult<()> {
    patch.text("status", Some(status.to_owned()));
    patch.text(
        "activeSlotKey",
        Some(format!("{}:inactive", credential.credential_id)),
    );
    let scope = [
        ("id", Compare::Equal(&credential.id)),
        ("status", Compare::Equal(&ACTIVE)),
        ("activeSlotKey", Compare::Equal(&credential.active_slot_key)),
    ];
    CREDENTIAL
        .update(connection, filter(&scope), &patch.parameters())
        .await?
        .map(|_| ())
        .ok_or_else(|| AuthError::internal("SCIM credential changed during mutation"))
}

struct IssueCredential<'a> {
    id: &'a str,
    digest: &'a str,
    scopes: &'a str,
    actor: &'a str,
    created: DateTime<Utc>,
    expires: DateTime<Utc>,
}

impl MssqlStore {
    async fn scim_issue(
        &self,
        connection: &mut MssqlConnection,
        parent: &str,
        slot: String,
        data: IssueCredential<'_>,
    ) -> AuthResult<ScimManagedCredential> {
        let mut row = Bindings::default();
        self.bind_id(&mut row, CREDENTIAL.table, None)?;
        for (field, value) in [
            (CONNECTION_REF, parent),
            ("credentialId", data.id),
            ("tokenDigest", data.digest),
            ("hashVersion", "v1"),
            ("activeSlotKey", slot.as_str()),
            ("status", ACTIVE),
            ("serializedScopes", data.scopes),
            ("createdBy", data.actor),
        ] {
            row.text(field, Some(value.to_owned()));
        }
        row.date("createdAt", data.created);
        row.date("expiresAt", data.expires);
        decode_credential(CREDENTIAL.insert(connection, &row.parameters()).await?)
    }

    async fn append_event(
        &self,
        connection: &mut MssqlConnection,
        parent: &str,
        event: ScimManagedConnectionEvent,
    ) -> AuthResult<()> {
        let mut row = Bindings::default();
        self.bind_id(&mut row, EVENT.table, None)?;
        row.text(CONNECTION_REF, Some(parent.to_owned()));
        row.text("eventKey", Some(format!("{parent}:{}", event.sequence)));
        row.integer("sequence", event.sequence);
        row.text("type", Some(event.kind));
        row.text("actorId", Some(event.actor_id));
        row.text("credentialId", event.credential_id);
        row.date("createdAt", event.created_at);
        _ = EVENT.insert(connection, &row.parameters()).await?;
        Ok(())
    }

    async fn scim_create_on(
        &self,
        connection: &mut MssqlConnection,
        data: &CreateScimManagedConnection,
    ) -> AuthResult<ScimManagedCreation> {
        let scope = [(
            "creationRequestId",
            Compare::Equal(&data.creation_request_id),
        )];
        if CONNECTION
            .first_for_update(connection, filter(&scope))
            .await?
            .is_some()
        {
            return Err(scim_creation_conflict());
        }
        let mut row = Bindings::default();
        self.bind_id(&mut row, CONNECTION.table, None)?;
        for (field, value) in [
            ("creationRequestId", data.creation_request_id.as_str()),
            ("connectionId", data.connection_id.as_str()),
            ("provisioningDomainId", data.provisioning_domain_id.as_str()),
            ("status", ACTIVE),
            ("createdBy", data.actor_id.as_str()),
        ] {
            row.text(field, Some(value.to_owned()));
        }
        row.date("createdAt", data.created_at);
        row.integer("revision", 2);
        let created = decode_connection(CONNECTION.insert(connection, &row.parameters()).await?)?;
        let credential = self
            .scim_issue(
                connection,
                &created.id,
                format!("{}:active:0", created.id),
                IssueCredential {
                    id: &data.credential_id,
                    digest: &data.token_digest,
                    scopes: &data.serialized_scopes,
                    actor: &data.actor_id,
                    created: data.created_at,
                    expires: data.expires_at,
                },
            )
            .await?;
        for (sequence, kind, credential_id) in [
            (1, "connection.created", None),
            (2, "credential.issued", Some(data.credential_id.clone())),
        ] {
            self.append_event(
                connection,
                &created.id,
                ScimManagedConnectionEvent {
                    sequence,
                    kind: kind.into(),
                    actor_id: data.actor_id.clone(),
                    credential_id,
                    created_at: data.created_at,
                },
            )
            .await?;
        }
        Ok(ScimManagedCreation {
            connection: created,
            credential,
        })
    }

    pub(super) async fn scim_create(
        &self,
        data: CreateScimManagedConnection,
    ) -> AuthResult<ScimManagedCreation> {
        let result = self
            .database
            .transaction(async |connection| self.scim_create_on(connection, &data).await)
            .await;
        if let Err(error) = &result
            && error.is_unique_violation()
        {
            let scope = [(
                "creationRequestId",
                Compare::Equal(&data.creation_request_id),
            )];
            if first(CONNECTION, &mut self.database.connect().await?, &scope)
                .await?
                .is_some()
            {
                return Err(scim_creation_conflict());
            }
        }
        result
    }

    pub(super) async fn scim_rotate(
        &self,
        data: RotateScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedCreation>> {
        self.database
            .transaction(async |connection| {
                let current = locked_connection(
                    connection,
                    &data.connection_id,
                    &data.provisioning_domain_id,
                )
                .await?;
                if current.status != ACTIVE {
                    return Err(scim_managed_conflict(
                        "Managed SCIM connection is not active",
                    ));
                }
                let credentials = active_credentials(connection, &current.id, 101).await?;
                let (expired, live): (Vec<_>, Vec<_>) =
                    credentials.into_iter().partition(|credential| {
                        credential.expires_at.timestamp_millis()
                            <= data.created_at.timestamp_millis()
                    });
                let slots: HashSet<_> = live
                    .iter()
                    .map(|credential| credential.active_slot_key.as_str())
                    .collect();
                let slot = (0..data.max_active_credentials)
                    .map(|slot| format!("{}:active:{slot}", current.id))
                    .find(|key| !slots.contains(key.as_str()));
                let Some(slot) = slot.filter(|_| slots.len() < data.max_active_credentials) else {
                    return Err(scim_managed_conflict(
                        "Managed SCIM connection has the maximum number of active credentials",
                    ));
                };
                let Some(parent) =
                    advance_revision(connection, &current, &Bindings::default()).await?
                else {
                    return Ok(None);
                };
                for credential in expired {
                    deactivate_credential(connection, &credential, "expired", Bindings::default())
                        .await?;
                }
                let credential = self
                    .scim_issue(
                        connection,
                        &parent.id,
                        slot,
                        IssueCredential {
                            id: &data.credential_id,
                            digest: &data.token_digest,
                            scopes: &data.serialized_scopes,
                            actor: &data.actor_id,
                            created: data.created_at,
                            expires: data.expires_at,
                        },
                    )
                    .await?;
                self.append_event(
                    connection,
                    &parent.id,
                    ScimManagedConnectionEvent {
                        sequence: parent.revision,
                        kind: "credential.rotated".into(),
                        actor_id: data.actor_id,
                        credential_id: Some(data.credential_id),
                        created_at: data.created_at,
                    },
                )
                .await?;
                Ok(Some(ScimManagedCreation {
                    connection: parent,
                    credential,
                }))
            })
            .await
    }

    pub(super) async fn scim_revoke(
        &self,
        data: RevokeScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.database
            .transaction(async |connection| {
                let current = locked_connection(
                    connection,
                    &data.connection_id,
                    &data.provisioning_domain_id,
                )
                .await?;
                let scope = [
                    (CONNECTION_REF, Compare::Equal(&current.id)),
                    ("credentialId", Compare::Equal(&data.credential_id)),
                ];
                let credential = first(CREDENTIAL, connection, &scope)
                    .await?
                    .map(decode_credential)
                    .transpose()?
                    .ok_or_else(missing_connection)?;
                if credential.status == "revoked" {
                    return Ok(Some(current));
                }
                if credential.status != ACTIVE || current.status != ACTIVE {
                    return Err(scim_managed_conflict(
                        "Managed SCIM credential is not active",
                    ));
                }
                let Some(parent) =
                    advance_revision(connection, &current, &Bindings::default()).await?
                else {
                    return Ok(None);
                };
                let now = Utc::now();
                let mut patch = Bindings::default();
                patch.date("revokedAt", now);
                patch.text("revokedBy", Some(data.actor_id.clone()));
                deactivate_credential(connection, &credential, "revoked", patch).await?;
                self.append_event(
                    connection,
                    &parent.id,
                    ScimManagedConnectionEvent {
                        sequence: parent.revision,
                        kind: "credential.revoked".into(),
                        actor_id: data.actor_id,
                        credential_id: Some(data.credential_id),
                        created_at: now,
                    },
                )
                .await?;
                Ok(Some(parent))
            })
            .await
    }

    pub(super) async fn scim_decommission(
        &self,
        data: DecommissionScimManagedConnection,
        complete: bool,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.database
            .transaction(async |connection| {
                let current = locked_connection(
                    connection,
                    &data.connection_id,
                    &data.provisioning_domain_id,
                )
                .await?;
                if current.status == "decommissioned"
                    || (!complete && current.status == "decommissioning")
                {
                    return Ok(Some(current));
                }
                if complete && current.status != "decommissioning" {
                    return Err(scim_managed_conflict(
                        "Managed SCIM connection did not begin decommissioning",
                    ));
                }
                if !complete && current.status != ACTIVE {
                    return Ok(None);
                }
                let now = Utc::now();
                let (status, at, by) = if complete {
                    ("decommissioned", "decommissionedAt", "decommissionedBy")
                } else {
                    (
                        "decommissioning",
                        "decommissionStartedAt",
                        "decommissionStartedBy",
                    )
                };
                let mut patch = Bindings::default();
                patch.text("status", Some(status.into()));
                patch.date(at, now);
                patch.text(by, Some(data.actor_id.clone()));
                let Some(parent) = advance_revision(connection, &current, &patch).await? else {
                    return Ok(None);
                };
                if !complete {
                    for credential in active_credentials(connection, &parent.id, 100).await? {
                        let mut patch = Bindings::default();
                        patch.date("decommissionedAt", now);
                        deactivate_credential(connection, &credential, "decommissioned", patch)
                            .await?;
                    }
                }
                self.append_event(
                    connection,
                    &parent.id,
                    ScimManagedConnectionEvent {
                        sequence: parent.revision,
                        kind: format!("connection.{status}"),
                        actor_id: data.actor_id,
                        credential_id: None,
                        created_at: now,
                    },
                )
                .await?;
                Ok(Some(parent))
            })
            .await
    }

    pub(super) async fn scim_read_credential(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedCredential>> {
        let scope = [("credentialId", Compare::Equal(&id))];
        first(CREDENTIAL, &mut self.database.connect().await?, &scope)
            .await?
            .map(decode_credential)
            .transpose()
    }

    pub(super) async fn scim_read_active_connection(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        let scope = [
            ("id", Compare::Equal(&id)),
            ("status", Compare::Equal(&ACTIVE)),
        ];
        first(CONNECTION, &mut self.database.connect().await?, &scope)
            .await?
            .map(decode_connection)
            .transpose()
    }

    pub(super) async fn scim_touch_credential(
        &self,
        id: &str,
        previous: Option<DateTime<Utc>>,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let previous = previous.map(iso);
        let last = previous
            .as_ref()
            .map_or(Compare::IsNull, |value| Compare::Equal(value));
        let scope = [
            ("id", Compare::Equal(&id)),
            ("status", Compare::Equal(&ACTIVE)),
            ("lastUsedAt", last),
        ];
        let at = iso(at);
        _ = CREDENTIAL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("lastUsedAt", &at)],
            )
            .await?;
        Ok(())
    }

    pub(super) async fn scim_get_state(
        &self,
        id: &str,
        domain: &str,
    ) -> AuthResult<Option<ScimManagedConnectionState>> {
        let mut connection = self.database.connect().await?;
        let Some(parent) = connection_on(&mut connection, id, domain).await? else {
            return Ok(None);
        };
        let scope = [(CONNECTION_REF, Compare::Equal(&parent.id))];
        let credentials = CREDENTIAL
            .find_many(
                &mut connection,
                &[],
                filter(&scope),
                Some(MssqlOrder {
                    column: "createdAt",
                    descending: true,
                }),
                None,
                None,
            )
            .await?
            .into_iter()
            .map(decode_credential)
            .collect::<AuthResult<_>>()?;
        Ok(Some(ScimManagedConnectionState {
            connection: parent,
            credentials,
        }))
    }

    pub(super) async fn scim_list_connection_records(
        &self,
        domain: &str,
    ) -> AuthResult<Vec<ScimManagedConnection>> {
        let scope = [("provisioningDomainId", Compare::Equal(&domain))];
        CONNECTION
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                Some(MssqlOrder {
                    column: "createdAt",
                    descending: true,
                }),
                None,
                None,
            )
            .await?
            .into_iter()
            .map(decode_connection)
            .collect()
    }

    pub(super) async fn scim_list_events(
        &self,
        id: &str,
        domain: &str,
        page: ScimManagedConnectionEventQuery,
    ) -> AuthResult<Option<ScimManagedConnectionEventPage>> {
        if page.limit < 0 || page.offset < 0 {
            return Err(AuthError::internal(
                "SCIM event pagination must be non-negative",
            ));
        }
        let mut connection = self.database.connect().await?;
        let Some(parent) = connection_on(&mut connection, id, domain).await? else {
            return Ok(None);
        };
        let scope = [(CONNECTION_REF, Compare::Equal(&parent.id))];
        let total = i64::try_from(EVENT.count(&mut connection, filter(&scope)).await?)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let events = if page.limit == 0 {
            Vec::new()
        } else {
            EVENT
                .find_many(
                    &mut connection,
                    &[],
                    filter(&scope),
                    Some(MssqlOrder {
                        column: "sequence",
                        descending: page.descending,
                    }),
                    Some(page.limit),
                    Some(page.offset),
                )
                .await?
                .into_iter()
                .map(decode_event)
                .collect::<AuthResult<_>>()?
        };
        Ok(Some(ScimManagedConnectionEventPage { events, total }))
    }
}
