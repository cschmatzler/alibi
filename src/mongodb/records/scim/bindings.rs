use crate::mongodb::records::{bson_date, compare, decode_record};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoOperator, MongoPredicate};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::scim::{ScimConnectionBinding, validate_scim_binding_domain};
use alibi_core::{AuthError, AuthResult};
use chrono::{DateTime, Duration, Utc};

pub(super) const MODEL: &str = "scimConnectionBinding";
const REVISION: &str = "decommissionRevision";
const STATUS: &str = "decommissionStatus";
const LEASE: &str = "decommissionLeaseId";
const EXPIRES: &str = "decommissionLeaseExpiresAt";

fn lease_expiry(now: DateTime<Utc>) -> ::mongodb::bson::DateTime {
    bson_date(now + Duration::minutes(5))
}

fn lease_filter(binding: &ScimConnectionBinding, lease: &str) -> [MongoPredicate; 3] {
    [
        MongoPredicate::equal("id", binding.id.as_str()),
        MongoPredicate::equal(REVISION, binding.decommission_revision),
        MongoPredicate::equal(LEASE, lease),
    ]
}

impl MongoAdapter {
    pub(super) async fn ensure_scim_binding(
        &self,
        id: &str,
        domain: Option<&str>,
        key: &str,
        terminal: bool,
    ) -> AuthResult<ScimConnectionBinding> {
        let mut operations = self.operations();
        let filter = [MongoPredicate::equal("connectionKey", key)];
        let read = |row| {
            let binding = decode_record(row)?;
            if terminal {
                validate_scim_binding_domain(&binding, domain)?;
            }
            Ok(binding)
        };
        if let Some(row) = operations.scim_find(MODEL, &filter).await? {
            return read(row);
        }
        let domain = domain.ok_or_else(|| {
            AuthError::internal(format!(
                "SCIM connection \"{id}\" has no persisted binding."
            ))
        })?;
        let now = bson_date(Utc::now());
        let mut row = doc! {
            "connectionId": id, "connectionKey": key, "provisioningDomainId": domain,
            "createdAt": now, STATUS: if terminal { "complete" } else { "active" },
            "decommissionReconciledUserCount": 0, "decommissionBatchCount": 0, REVISION: 0,
        };
        if terminal {
            row.extend(doc! { "decommissionedAt": now, "decommissionCompletedAt": now });
        }
        match operations.create(MODEL, row).await {
            Ok(row) => read(row),
            Err(error) => match operations.scim_find(MODEL, &filter).await? {
                Some(row) => read(row),
                None => Err(error.into()),
            },
        }
    }
}

impl MongoOperations<'_> {
    pub(in crate::mongodb::records) async fn scim_binding(
        &mut self,
        id: &str,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        self.scim_find(MODEL, &[MongoPredicate::equal("id", id)])
            .await?
            .map(decode_record)
            .transpose()
    }

    pub(in crate::mongodb::records) async fn fence_scim_binding(
        &mut self,
        id: &str,
        key: &str,
    ) -> AuthResult<()> {
        let result = self
            .increment_one(
                MODEL,
                &[
                    MongoPredicate::equal("connectionId", id),
                    MongoPredicate::equal("connectionKey", key),
                    MongoPredicate::equal(STATUS, "active"),
                ],
                doc! { REVISION: 1 },
                Document::new(),
            )
            .await?;
        result.map(|_| ()).ok_or_else(|| AuthError::Api {
            status: 401,
            code: None,
            message: "SCIM connection is decommissioned".into(),
        })
    }

    pub(super) async fn acquire_scim_lease(
        &mut self,
        binding: ScimConnectionBinding,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        let now = Utc::now();
        let lease = ::mongodb::bson::Uuid::new().to_string().replace('-', "");
        self.increment_one(
            MODEL,
            &[
                MongoPredicate::equal("id", binding.id),
                MongoPredicate::equal(REVISION, binding.decommission_revision),
                MongoPredicate::equal(STATUS, binding.decommission_status),
            ],
            doc! { REVISION: 1 },
            doc! {
                STATUS: "reconciling", LEASE: lease, EXPIRES: lease_expiry(now),
                "decommissionedAt": bson_date(binding.decommissioned_at.unwrap_or(now)),
                "decommissionCompletedAt": Bson::Null,
            },
        )
        .await?
        .map(decode_record)
        .transpose()
    }

    pub(super) async fn release_scim_lease(&mut self, id: &str, lease: &str) -> AuthResult<()> {
        _ = self
            .increment_one(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal(LEASE, lease),
                    compare(STATUS, MongoOperator::NotEqual, "complete"),
                ],
                doc! { REVISION: 1 },
                doc! { LEASE: Bson::Null, EXPIRES: Bson::Null },
            )
            .await?;
        Ok(())
    }

    pub(in crate::mongodb::records) async fn renew_scim_lease(
        &mut self,
        binding: &ScimConnectionBinding,
        lease: &str,
    ) -> AuthResult<bool> {
        let [id, revision, owner] = lease_filter(binding, lease);
        Ok(self
            .update(
                MODEL,
                &[
                    id,
                    revision,
                    owner,
                    MongoPredicate::equal(STATUS, "reconciling"),
                ],
                doc! { EXPIRES: lease_expiry(Utc::now()) },
            )
            .await?
            .is_some())
    }

    pub(in crate::mongodb::records) async fn advance_scim_lease(
        &mut self,
        binding: &ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        let now = Utc::now();
        let mut increment = doc! { REVISION: 1 };
        let mut set = if more {
            doc! { EXPIRES: lease_expiry(now) }
        } else {
            doc! { STATUS: "complete", "decommissionCompletedAt": bson_date(now), LEASE: Bson::Null, EXPIRES: Bson::Null }
        };
        if let Some(cursor) = cursor {
            let count =
                i64::try_from(count).map_err(|error| AuthError::internal(error.to_string()))?;
            increment.extend(
                doc! { "decommissionReconciledUserCount": count, "decommissionBatchCount": 1 },
            );
            _ = set.insert("decommissionCursorUserId", cursor);
        }
        self.increment_one(MODEL, &lease_filter(binding, lease), increment, set)
            .await?
            .map(decode_record)
            .transpose()
    }
}
