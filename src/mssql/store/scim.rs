pub(super) mod bindings;
pub(super) mod groups;
mod managed;
pub(super) mod projection;
pub(super) mod resources;
pub(super) mod users;

use super::{MssqlStore, filter, first, relation, values};
use crate::mssql::{MssqlConnection, query_error};
use alibi_core::{
    AuthResult,
    store::scim::{
        CreateScimManagedConnection, DecommissionScimManagedConnection,
        RevokeScimManagedCredential, RotateScimManagedCredential, ScimConnectionBinding,
        ScimGroupMemberships, ScimGroupPage, ScimGroupRecord, ScimIdentityTombstone,
        ScimManagedConnection, ScimManagedConnectionEventPage, ScimManagedConnectionEventQuery,
        ScimManagedConnectionState, ScimManagedCreation, ScimManagedCredential, ScimManagedStore,
        ScimProjectionCandidate, ScimUserPage, ScimUserRecord,
    },
};
use alibi_schema_registry::{
    MSSQL_SCIM_MANAGED_SCHEMA, MSSQL_SCIM_MANAGED_SERIAL_SCHEMA, MSSQL_SCIM_SCHEMA,
    MSSQL_SCIM_SERIAL_SCHEMA,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

impl MssqlStore {
    /// Install SCIM resource and connection binding tables, with the managed credential catalog when enabled.
    pub async fn migrate_scim(&self, managed_connections: bool) -> AuthResult<()> {
        let (base, managed) = if self.config.advanced.database.serial_ids() {
            (MSSQL_SCIM_SERIAL_SCHEMA, MSSQL_SCIM_MANAGED_SERIAL_SCHEMA)
        } else {
            (MSSQL_SCIM_SCHEMA, MSSQL_SCIM_MANAGED_SCHEMA)
        };
        let assets = [base, managed];
        let count = if managed_connections { 2 } else { 1 };
        self.database
            .apply_schema_assets_after(&assets[..count], upgrade_nullable_keys)
            .await
    }
}

async fn upgrade_nullable_keys(connection: &mut MssqlConnection, schema: &str) -> AuthResult<()> {
    let rows = connection
        .query(
            r#"
        SELECT t.name AS tableName, k.name AS keyName
        FROM sys.key_constraints AS k
        INNER JOIN sys.tables AS t ON t.object_id = k.parent_object_id
        INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
        INNER JOIN sys.index_columns AS ic ON ic.object_id = t.object_id
            AND ic.index_id = k.unique_index_id AND ic.key_ordinal = 1
        INNER JOIN sys.columns AS c ON c.object_id = t.object_id AND c.column_id = ic.column_id
        WHERE s.name = @P1 AND t.name IN (N'scimUser', N'scimGroup')
            AND k.type = 'UQ' AND c.name = N'externalIdKey'
            AND NOT EXISTS (SELECT 1 FROM sys.index_columns AS other
                WHERE other.object_id = t.object_id AND other.index_id = k.unique_index_id
                    AND other.key_ordinal > 1)
    "#,
            &[&schema],
        )
        .await
        .map_err(query_error)?
        .into_first_result()
        .await
        .map_err(query_error)?;
    let quote = |name: &str| format!("[{}]", name.replace(']', "]]"));
    for row in rows {
        let table = values::required::<&str>(&row, "tableName")?;
        let constraint = values::required::<&str>(&row, "keyName")?;
        let sql = format!(
            "ALTER TABLE {}.{} DROP CONSTRAINT {}",
            quote(schema),
            quote(table),
            quote(constraint)
        );
        _ = connection.execute(sql, &[]).await.map_err(query_error)?;
    }
    Ok(())
}

#[async_trait]
impl ScimManagedStore for MssqlStore {
    fn supports_scim_transactions(&self) -> bool {
        true
    }

    async fn create_scim_managed_connection(
        &self,
        data: CreateScimManagedConnection,
    ) -> AuthResult<ScimManagedCreation> {
        self.scim_create(data).await
    }

    async fn rotate_scim_managed_credential(
        &self,
        data: RotateScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedCreation>> {
        self.scim_rotate(data).await
    }

    async fn revoke_scim_managed_credential(
        &self,
        data: RevokeScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.scim_revoke(data).await
    }

    async fn decommission_scim_managed_connection(
        &self,
        data: DecommissionScimManagedConnection,
        complete: bool,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.scim_decommission(data, complete).await
    }

    async fn find_scim_managed_credential(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedCredential>> {
        self.scim_read_credential(id).await
    }

    async fn find_scim_active_managed_connection(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        self.scim_read_active_connection(id).await
    }

    async fn record_scim_credential_use(
        &self,
        id: &str,
        previous: Option<DateTime<Utc>>,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.scim_touch_credential(id, previous, at).await
    }

    async fn get_scim_managed_connection(
        &self,
        id: &str,
        domain: &str,
    ) -> AuthResult<Option<ScimManagedConnectionState>> {
        self.scim_get_state(id, domain).await
    }

    async fn list_scim_managed_connections(
        &self,
        domain: &str,
    ) -> AuthResult<Vec<ScimManagedConnection>> {
        self.scim_list_connection_records(domain).await
    }

    async fn list_scim_managed_connection_events(
        &self,
        id: &str,
        domain: &str,
        page: ScimManagedConnectionEventQuery,
    ) -> AuthResult<Option<ScimManagedConnectionEventPage>> {
        self.scim_list_events(id, domain, page).await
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
        self.acquire_scim_lease(binding).await
    }

    async fn release_scim_decommission_lease(&self, id: &str, lease: &str) -> AuthResult<()> {
        self.release_scim_lease(id, lease).await
    }

    async fn scim_user_domain_stable(&self, id: &str, domain: &str) -> AuthResult<bool> {
        resources::domain_stable(
            &mut self.database.connect().await?,
            resources::USER,
            id,
            domain,
        )
        .await
    }

    async fn scim_group_domain_stable(&self, id: &str, domain: &str) -> AuthResult<bool> {
        resources::domain_stable(
            &mut self.database.connect().await?,
            resources::GROUP,
            id,
            domain,
        )
        .await
    }

    async fn list_scim_users(
        &self,
        id: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimUserPage> {
        let (total_results, users) = resources::page(
            &mut self.database.connect().await?,
            resources::USER,
            id,
            filters,
            (offset, count),
            resources::user,
        )
        .await?;
        Ok(ScimUserPage {
            total_results,
            users,
        })
    }

    async fn list_scim_groups(
        &self,
        id: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimGroupPage> {
        let (total_results, groups) = resources::page(
            &mut self.database.connect().await?,
            resources::GROUP,
            id,
            filters,
            (offset, count),
            resources::group,
        )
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
        resources::get(
            &mut self.database.connect().await?,
            resources::USER,
            id,
            connection,
            resources::user,
        )
        .await
    }

    async fn get_scim_group(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<ScimGroupRecord>> {
        resources::get(
            &mut self.database.connect().await?,
            resources::GROUP,
            id,
            connection,
            resources::group,
        )
        .await
    }

    async fn scim_group_members(
        &self,
        group: &str,
        connection: &str,
    ) -> AuthResult<ScimGroupMemberships> {
        resources::group_members(&mut self.database.connect().await?, group, connection).await
    }

    async fn find_scim_identity_tombstone(
        &self,
        connection: &str,
        key: &str,
    ) -> AuthResult<Option<ScimIdentityTombstone>> {
        resources::tombstone(&mut self.database.connect().await?, connection, key).await
    }

    async fn scim_profile_source(&self, user: &str) -> AuthResult<Option<String>> {
        resources::profile_source(&mut self.database.connect().await?, user).await
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        resources::candidates(&mut self.database.connect().await?, domain, cursor).await
    }
}
