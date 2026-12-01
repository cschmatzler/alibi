use super::{
    MssqlStore, default_page, filter, first, relation,
    values::{Bindings, id, optional_timestamp, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlRelation, Row};
use alibi_core::{
    AuthError, AuthResult,
    store::OrganizationRoleStore,
    types::{
        CreateOrganizationRole, OrganizationRole, OrganizationRoleSelector, UpdateOrganizationRole,
    },
};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: MssqlRelation<'_> = relation("organizationRole");

fn scope<'a>(
    org: &'a &str,
    selector: &'a OrganizationRoleSelector,
) -> [(&'static str, Compare<'a>); 2] {
    [
        ("organizationId", Compare::Equal(org)),
        match selector {
            OrganizationRoleSelector::Id(id) => ("id", Compare::Equal(id)),
            OrganizationRoleSelector::Name(name) => ("role", Compare::Equal(name)),
        },
    ]
}

fn decode(row: Row) -> AuthResult<OrganizationRole> {
    Ok(OrganizationRole {
        id: id(&row, "id")?,
        organization_id: id(&row, "organizationId")?,
        role: required::<&str>(&row, "role")?.to_owned(),
        permission: required::<&str>(&row, "permission")?.to_owned().into(),
        created_at: timestamp(&row, "createdAt")?,
        updated_at: optional_timestamp(&row, "updatedAt")?,
    })
}

#[async_trait]
impl OrganizationRoleStore for MssqlStore {
    async fn create_organization_role(
        &self,
        data: CreateOrganizationRole,
    ) -> AuthResult<OrganizationRole> {
        let mut insert = Bindings::default();
        if let Some(id) = self.new_id("organizationRole")? {
            insert.text("id", Some(id));
        }
        insert.text("organizationId", Some(data.organization_id));
        insert.text("role", Some(data.role));
        insert.text(
            "permission",
            Some(alibi_core::utils::json::to_string(&data.permission)?),
        );
        insert.date("createdAt", Utc::now());
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &insert.parameters())
                .await?,
        )
    }

    async fn get_organization_role(
        &self,
        org: &str,
        selector: &OrganizationRoleSelector,
    ) -> AuthResult<Option<OrganizationRole>> {
        first(
            MODEL,
            &mut self.database.connect().await?,
            &scope(&org, selector),
        )
        .await?
        .map(decode)
        .transpose()
    }

    async fn list_organization_roles(&self, org: &str) -> AuthResult<Vec<OrganizationRole>> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        default_page(
            self,
            MODEL,
            &mut self.database.connect().await?,
            &[],
            &scoped,
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    async fn count_organization_roles(&self, org: &str) -> AuthResult<usize> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        let count = MODEL
            .count(&mut self.database.connect().await?, filter(&scoped))
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Organization role count overflow"))
    }

    async fn has_organization_role_members(&self, org: &str, role: &str) -> AuthResult<bool> {
        let role_pattern = format!("%{role}%");
        let scoped = [
            ("organizationId", Compare::Equal(&org)),
            ("role", Compare::Like(&role_pattern)),
        ];
        let rows = default_page(
            self,
            super::members::MODEL,
            &mut self.database.connect().await?,
            &["role"],
            &scoped,
        )
        .await?;
        for row in rows {
            if required::<&str>(&row, "role")?
                .split(',')
                .map(str::trim)
                .any(|part| part == role)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn update_organization_role(
        &self,
        org: &str,
        selector: &OrganizationRoleSelector,
        data: UpdateOrganizationRole,
    ) -> AuthResult<OrganizationRole> {
        let mut patch = Bindings::default();
        if let Some(role) = data.role {
            patch.text("role", Some(role));
        }
        if let Some(permission) = data.permission {
            patch.text(
                "permission",
                Some(alibi_core::utils::json::to_string(&permission)?),
            );
        }
        patch.date("updatedAt", Utc::now());
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope(&org, selector)),
                &patch.parameters(),
            )
            .await?
            .map(decode)
            .transpose()?
            .ok_or_else(|| AuthError::bad_request("Role not found"))
    }

    async fn delete_organization_role(
        &self,
        org: &str,
        selector: &OrganizationRoleSelector,
    ) -> AuthResult<bool> {
        Ok(MODEL
            .delete_many(
                &mut self.database.connect().await?,
                filter(&scope(&org, selector)),
            )
            .await?
            > 0)
    }
}
