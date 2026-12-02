use super::{
    MssqlStore, filter, first,
    managed::integer,
    relation,
    values::{Bindings, id, iso, optional_text, optional_timestamp, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, ToSql};
use alibi_core::{
    AuthError, AuthResult,
    store::scim::{ScimConnectionBinding, validate_scim_binding_domain},
    utils::id::generate_id,
};
use chrono::{DateTime, Duration, Utc};

pub(super) const MODEL: MssqlRelation<'_> = relation("scimConnectionBinding");
const REVISION: &str = "decommissionRevision";
const STATUS: &str = "decommissionStatus";
const LEASE: &str = "decommissionLeaseId";
const EXPIRES: &str = "decommissionLeaseExpiresAt";

fn lease_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::minutes(5)
}

fn decode(row: Row) -> AuthResult<ScimConnectionBinding> {
    Ok(ScimConnectionBinding {
        id: id(&row, "id")?,
        connection_id: required::<&str>(&row, "connectionId")?.to_owned(),
        connection_key: required::<&str>(&row, "connectionKey")?.to_owned(),
        provisioning_domain_id: required::<&str>(&row, "provisioningDomainId")?.to_owned(),
        created_at: timestamp(&row, "createdAt")?,
        decommission_status: required::<&str>(&row, STATUS)?.to_owned(),
        decommission_cursor_user_id: optional_text(&row, "decommissionCursorUserId")?,
        decommission_reconciled_user_count: integer(&row, "decommissionReconciledUserCount")?,
        decommission_batch_count: integer(&row, "decommissionBatchCount")?,
        decommission_revision: integer(&row, REVISION)?,
        decommissioned_at: optional_timestamp(&row, "decommissionedAt")?,
        decommission_completed_at: optional_timestamp(&row, "decommissionCompletedAt")?,
        decommission_lease_id: optional_text(&row, LEASE)?,
        decommission_lease_expires_at: optional_timestamp(&row, EXPIRES)?,
    })
}

fn lease_scope<'a>(
    binding: &'a ScimConnectionBinding,
    lease: &'a &str,
) -> [(&'static str, Compare<'a>); 3] {
    [
        ("id", Compare::Equal(&binding.id)),
        (REVISION, Compare::Equal(&binding.decommission_revision)),
        (LEASE, Compare::Equal(lease)),
    ]
}

impl MssqlStore {
    pub(super) async fn ensure_scim_binding(
        &self,
        id: &str,
        domain: Option<&str>,
        key: &str,
        terminal: bool,
    ) -> AuthResult<ScimConnectionBinding> {
        let scope = [("connectionKey", Compare::Equal(&key))];
        let read = |row| {
            let binding = decode(row)?;
            if terminal {
                validate_scim_binding_domain(&binding, domain)?;
            }
            Ok(binding)
        };
        let mut connection = self.database.connect().await?;
        if let Some(row) = first(MODEL, &mut connection, &scope).await? {
            return read(row);
        }
        let domain = domain.ok_or_else(|| {
            AuthError::internal(format!(
                "SCIM connection \"{id}\" has no persisted binding."
            ))
        })?;
        let now = Utc::now();
        let mut row = Bindings::default();
        self.bind_id(&mut row, MODEL.table, None)?;
        row.text("connectionId", Some(id.into()));
        row.text("connectionKey", Some(key.into()));
        row.text("provisioningDomainId", Some(domain.into()));
        row.date("createdAt", now);
        row.text(
            STATUS,
            Some(if terminal { "complete" } else { "active" }.into()),
        );
        row.integer("decommissionReconciledUserCount", 0);
        row.integer("decommissionBatchCount", 0);
        row.integer(REVISION, 0);
        if terminal {
            row.date("decommissionedAt", now);
            row.date("decommissionCompletedAt", now);
        }
        match MODEL.insert(&mut connection, &row.parameters()).await {
            Ok(row) => read(row),
            Err(error) if error.is_unique_violation() => {
                match first(MODEL, &mut connection, &scope).await? {
                    Some(row) => read(row),
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    pub(super) async fn acquire_scim_lease(
        &self,
        binding: ScimConnectionBinding,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        let now = Utc::now();
        let mut patch = Bindings::default();
        patch.text(STATUS, Some("reconciling".into()));
        patch.text(LEASE, Some(generate_id(32)));
        patch.date(EXPIRES, lease_expiry(now));
        patch.date("decommissionedAt", binding.decommissioned_at.unwrap_or(now));
        patch.text("decommissionCompletedAt", None);
        let scope = [
            ("id", Compare::Equal(&binding.id)),
            (REVISION, Compare::Equal(&binding.decommission_revision)),
            (STATUS, Compare::Equal(&binding.decommission_status)),
        ];
        MODEL
            .increment_one(
                &mut self.database.connect().await?,
                filter(&scope),
                &patch.parameters(),
                &[(REVISION, &1_i32)],
            )
            .await?
            .map(decode)
            .transpose()
    }

    pub(super) async fn release_scim_lease(&self, id: &str, lease: &str) -> AuthResult<()> {
        let scope = [
            ("id", Compare::Equal(&id)),
            (LEASE, Compare::Equal(&lease)),
            (STATUS, Compare::NotEqual(&"complete")),
        ];
        let null = Option::<String>::None;
        _ = MODEL
            .increment_one(
                &mut self.database.connect().await?,
                filter(&scope),
                &[(LEASE, &null), (EXPIRES, &null)],
                &[(REVISION, &1_i32)],
            )
            .await?;
        Ok(())
    }
}

pub(in crate::mssql::store) async fn binding_on(
    connection: &mut MssqlConnection,
    id: &str,
) -> AuthResult<Option<ScimConnectionBinding>> {
    let scope = [("id", Compare::Equal(&id))];
    first(MODEL, connection, &scope)
        .await?
        .map(decode)
        .transpose()
}

pub(in crate::mssql::store) async fn fence_binding(
    connection: &mut MssqlConnection,
    id: &str,
    key: &str,
) -> AuthResult<()> {
    let scope = [
        ("connectionId", Compare::Equal(&id)),
        ("connectionKey", Compare::Equal(&key)),
        (STATUS, Compare::Equal(&"active")),
    ];
    MODEL
        .increment_one(connection, filter(&scope), &[], &[(REVISION, &1_i32)])
        .await?
        .map(|_| ())
        .ok_or_else(|| AuthError::Api {
            status: 401,
            code: None,
            message: "SCIM connection is decommissioned".into(),
        })
}

pub(in crate::mssql::store) async fn renew_lease(
    connection: &mut MssqlConnection,
    binding: &ScimConnectionBinding,
    lease: &str,
) -> AuthResult<bool> {
    let [id, revision, owner] = lease_scope(binding, &lease);
    let scope = [
        id,
        revision,
        owner,
        (STATUS, Compare::Equal(&"reconciling")),
    ];
    let expiry = iso(lease_expiry(Utc::now()));
    Ok(MODEL
        .update(connection, filter(&scope), &[(EXPIRES, &expiry)])
        .await?
        .is_some())
}

pub(in crate::mssql::store) async fn advance_lease(
    connection: &mut MssqlConnection,
    binding: &ScimConnectionBinding,
    lease: &str,
    cursor: Option<&str>,
    count: usize,
    more: bool,
) -> AuthResult<Option<ScimConnectionBinding>> {
    let scope = lease_scope(binding, &lease);
    let now = Utc::now();
    let mut patch = Bindings::default();
    if more {
        patch.date(EXPIRES, lease_expiry(now));
    } else {
        patch.text(STATUS, Some("complete".into()));
        patch.date("decommissionCompletedAt", now);
        patch.text(LEASE, None);
        patch.text(EXPIRES, None);
    }
    let count = i64::try_from(count).map_err(|error| AuthError::internal(error.to_string()))?;
    let mut increment: Vec<(&str, &dyn ToSql)> = vec![(REVISION, &1_i32)];
    if let Some(cursor) = cursor {
        increment.extend([
            ("decommissionReconciledUserCount", &count as &dyn ToSql),
            ("decommissionBatchCount", &1_i32),
        ]);
        patch.text("decommissionCursorUserId", Some(cursor.into()));
    }
    MODEL
        .increment_one(connection, filter(&scope), &patch.parameters(), &increment)
        .await?
        .map(decode)
        .transpose()
}
