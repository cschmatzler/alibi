use crate::store::OrganizationStore;
use crate::store::stateless::StatelessStore;
use crate::{AuthError, AuthResult, CreateOrganization, Organization, UpdateOrganization};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;
use std::collections::BTreeMap;

async fn organization_fields(
    mut fields: crate::field_policy::FieldValues,
) -> AuthResult<BTreeMap<String, Value>> {
    fields.apply_adapter_transforms_async().await?;
    fields
        .into_iter()
        .map(|(name, value)| {
            if matches!(
                name.as_str(),
                "id" | "name" | "slug" | "logo" | "metadata" | "createdAt" | "created_at"
            ) {
                return Err(AuthError::config(
                    "additional organization fields cannot overwrite plugin fields",
                ));
            }
            Ok((name, value.to_json_value()?))
        })
        .collect()
}

fn patch(row: &mut Organization, update: UpdateOrganization, fields: BTreeMap<String, Value>) {
    if let Some(name) = update.name {
        row.name = name;
    }
    if let Some(slug) = update.slug {
        row.slug = slug;
    }
    if let Some(logo) = update.logo {
        row.logo = logo;
    }
    if let Some(metadata) = update.metadata {
        row.metadata = Some(metadata.into());
    }
    row.additional_fields.extend(fields);
}

#[async_trait]
impl OrganizationStore for StatelessStore {
    async fn create_organization(&self, data: CreateOrganization) -> AuthResult<Organization> {
        let now = Utc::now();
        let row = Organization {
            additional_fields: organization_fields(data.additional_fields).await?,
            id: match data.id {
                Some(id) => id,
                None => self.generate_model_id("organization")?,
            },
            name: data.name,
            slug: data.slug,
            logo: data.logo,
            metadata: data.metadata.map(Into::into),
            created_at: now,
        };
        super::insert_record(
            &mut self.organization_state()?.organizations,
            row.id.clone(),
            row,
            "organization",
        )
    }
    async fn get_organization_by_id(&self, id: &str) -> AuthResult<Option<Organization>> {
        Ok(self.organization_state()?.organizations.get(id).cloned())
    }
    async fn get_organization_by_slug(&self, slug: &str) -> AuthResult<Option<Organization>> {
        Ok(self
            .organization_state()?
            .organizations
            .values()
            .find(|row| row.slug == slug)
            .cloned())
    }
    async fn list_organizations_by_ids(&self, ids: &[String]) -> AuthResult<Vec<Organization>> {
        Ok(self
            .organization_state()?
            .organizations
            .values()
            .filter(|row| ids.contains(&row.id))
            .cloned()
            .collect())
    }
    async fn update_organization(
        &self,
        id: &str,
        update: UpdateOrganization,
    ) -> AuthResult<Organization> {
        self.update_organization_if_present(id, update)
            .await?
            .ok_or_else(|| AuthError::not_found("Organization not found"))
    }
    async fn patch_organization_if_present(
        &self,
        id: &str,
        mut update: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        let fields = organization_fields(std::mem::take(&mut update.additional_fields)).await?;
        let mut state = self.organization_state()?;
        let Some(row) = state.organizations.get_mut(id) else {
            return Ok(None);
        };
        // Memory adapter Object.assign accepts an empty patch. No synthesized timestamp.
        patch(row, update, fields);
        Ok(Some(row.clone()))
    }
    async fn update_organization_if_present(
        &self,
        id: &str,
        update: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        self.patch_organization_if_present(id, update).await
    }
    async fn delete_organization(&self, id: &str) -> AuthResult<()> {
        let mut state = self.organization_state()?;
        state.members.retain(|_, row| row.organization_id != id);
        state.invitations.retain(|_, row| row.organization_id != id);
        _ = state.organizations.shift_remove(id);
        Ok(())
    }
    async fn list_user_organizations(&self, user_id: &str) -> AuthResult<Vec<Organization>> {
        let state = self.organization_state()?;
        Ok(self
            .find_many_limit
            .collect(state.members.values().filter(|row| row.user_id == user_id))
            .into_iter()
            .filter_map(|row| state.organizations.get(&row.organization_id).cloned())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CreateMember;
    use crate::config::{AdvancedDatabaseConfig, DatabaseIdStrategy};
    use crate::store::MemberStore;
    use crate::utils::json::JsValue;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn configured_ids_and_field_patches_reach_organization_storage() {
        let store = StatelessStore::with_in_memory_sessions(100).with_database_id_policy(
            AdvancedDatabaseConfig {
                generate_id: Some(DatabaseIdStrategy::Custom(Arc::new(
                    |model: &str, _size: Option<usize>| Ok(Some(format!("fixture-{model}"))),
                ))),
                ..Default::default()
            },
        );
        let mut create = CreateOrganization::new("Original", "original");
        create.additional_fields = [
            ("region".into(), JsValue::String("north".into())),
            ("plan".into(), JsValue::String("standard".into())),
        ]
        .into_iter()
        .collect();
        let org = store.create_organization(create).await.unwrap();
        assert_eq!(org.id, "fixture-organization");
        assert_eq!(org.additional_fields["region"], "north");
        let member = store
            .create_member(CreateMember {
                organization_id: org.id.clone(),
                user_id: "owner".into(),
                role: "owner".into(),
            })
            .await
            .unwrap();
        assert_eq!(member.id, "fixture-member");

        _ = store
            .patch_organization_if_present(
                &org.id,
                UpdateOrganization {
                    additional_fields: [("plan".into(), JsValue::Null)].into_iter().collect(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let stored = store
            .get_organization_by_id(&org.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.additional_fields["region"], "north");
        assert_eq!(stored.additional_fields["plan"], Value::Null);

        let collision = store
            .create_organization(CreateOrganization::new("Other", "other"))
            .await
            .unwrap_err();
        assert!(collision.is_unique_violation());
        let stored = store
            .get_organization_by_id(&org.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(json!(stored.name), json!("Original"));
    }
}
