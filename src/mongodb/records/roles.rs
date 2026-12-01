use super::{bson_date, compare, decode_record, text};
use crate::mongodb::{MongoAdapter, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::doc;
use alibi_core::store::OrganizationRoleStore;
use alibi_core::types::{
    CreateOrganizationRole, OrganizationRole, OrganizationRoleSelector, UpdateOrganizationRole,
};
use alibi_core::{AuthError, AuthResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MODEL: &str = "organizationRole";

fn scope(org: &str) -> MongoPredicate {
    MongoPredicate::equal("organizationId", org)
}

fn scoped(org: &str, selector: &OrganizationRoleSelector) -> [MongoPredicate; 2] {
    [
        scope(org),
        match selector {
            OrganizationRoleSelector::Id(id) => MongoPredicate::equal("id", id.as_str()),
            OrganizationRoleSelector::Name(name) => MongoPredicate::equal("role", name.as_str()),
        },
    ]
}

#[async_trait]
impl OrganizationRoleStore for MongoAdapter {
    async fn create_organization_role(
        &self,
        data: CreateOrganizationRole,
    ) -> AuthResult<OrganizationRole> {
        decode_record(self.operations().create(MODEL, doc! {
            "organizationId": data.organization_id, "role": data.role,
            "permission": alibi_core::utils::json::to_string(&data.permission)?, "createdAt": bson_date(Utc::now()),
        }).await?)
    }

    async fn get_organization_role(
        &self,
        org: &str,
        selector: &OrganizationRoleSelector,
    ) -> AuthResult<Option<OrganizationRole>> {
        self.operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &scoped(org, selector),
                    ..MongoQuery::default()
                },
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn list_organization_roles(&self, org: &str) -> AuthResult<Vec<OrganizationRole>> {
        self.operations()
            .find_many(
                MODEL,
                MongoQuery {
                    filter: &[scope(org)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_record)
            .collect()
    }

    async fn count_organization_roles(&self, org: &str) -> AuthResult<usize> {
        let count = self.operations().count(MODEL, &[scope(org)]).await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Organization role count overflow"))
    }

    async fn has_organization_role_members(&self, org: &str, role: &str) -> AuthResult<bool> {
        let page = self
            .operations()
            .find_many(
                "member",
                MongoQuery {
                    filter: &[scope(org), compare("role", MongoOperator::Contains, role)],
                    select: Some(&["role"]),
                    ..MongoQuery::default()
                },
            )
            .await?;
        for row in page {
            if text(&row, "role")?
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
        let mut role = self
            .get_organization_role(org, selector)
            .await?
            .ok_or_else(|| AuthError::bad_request("Role not found"))?;
        let now = bson_date(Utc::now());
        let mut patch = doc! { "updatedAt": now };
        if let Some(name) = data.role {
            _ = patch.insert("role", name.clone());
            role.role = name;
        }
        if let Some(permissions) = data.permission {
            let permissions = alibi_core::utils::json::to_string(&permissions)?;
            _ = patch.insert("permission", permissions.clone());
            role.permission = permissions.into();
        }
        _ = self
            .operations()
            .update_many(MODEL, &scoped(org, selector), patch)
            .await?;
        role.updated_at = DateTime::from_timestamp_millis(now.timestamp_millis());
        Ok(role)
    }

    async fn delete_organization_role(
        &self,
        org: &str,
        selector: &OrganizationRoleSelector,
    ) -> AuthResult<bool> {
        Ok(self
            .operations()
            .consume_one(MODEL, &scoped(org, selector))
            .await?
            .is_some())
    }
}
