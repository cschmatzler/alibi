use super::{bson_date, decode_record, from_bson, to_bson};
use crate::mongodb::{MongoAdapter, MongoJoin, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::field_policy::FieldValues;
use alibi_core::store::OrganizationStore;
use alibi_core::utils::json::{JsValue, parse_value, to_string};
use alibi_core::{AuthError, AuthResult, CreateOrganization, Organization, UpdateOrganization};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: &str = "organization";

fn decode(mut row: Document) -> AuthResult<Organization> {
    let metadata = match row.remove("metadata") {
        Some(Bson::String(value)) if !value.is_empty() => {
            Some(parse_value(&value).unwrap_or(JsValue::Null))
        }
        None | Some(Bson::String(_) | Bson::Null | Bson::Undefined) => None,
        Some(value) => Some(from_bson(value)),
    };
    let mut organization: Organization = decode_record(row)?;
    organization.metadata = metadata;
    Ok(organization)
}

impl MongoAdapter {
    async fn organization_fields(
        &self,
        mut fields: FieldValues,
        row: &mut Document,
    ) -> AuthResult<()> {
        let model = &self.model(MODEL)?.definition;
        let reserved = [
            "id",
            "_id",
            "name",
            "slug",
            "logo",
            "metadata",
            "createdAt",
            "created_at",
        ];
        fields.apply_adapter_transforms_with_json_text().await?;
        for (name, value) in &fields {
            let column = fields.binding_name(name);
            if reserved
                .iter()
                .any(|key| *key == name || model.field_name(key) == model.field_name(column))
            {
                return Err(AuthError::config(
                    "additional organization fields cannot overwrite plugin fields",
                ));
            }
            _ = row.insert(column, to_bson(value));
        }
        Ok(())
    }

    async fn read_organization(
        &self,
        field: &str,
        value: &str,
    ) -> AuthResult<Option<Organization>> {
        self.operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &[MongoPredicate::equal(field, value)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .map(decode)
            .transpose()
    }
}

#[async_trait]
impl OrganizationStore for MongoAdapter {
    async fn create_organization(&self, data: CreateOrganization) -> AuthResult<Organization> {
        let mut row =
            doc! { "name": data.name, "slug": data.slug, "createdAt": bson_date(Utc::now()) };
        if let Some(id) = data.id.filter(|id| !id.is_empty()) {
            _ = row.insert("id", id);
        }
        if let Some(logo) = data.logo {
            _ = row.insert("logo", logo);
        }
        if let Some(metadata) = data
            .metadata
            .filter(|value| JsValue::from(value.clone()).is_truthy())
        {
            _ = row.insert("metadata", to_string(&metadata)?);
        }
        self.organization_fields(data.additional_fields, &mut row)
            .await?;
        decode(self.operations().create(MODEL, row).await?)
    }

    async fn get_organization_by_id(&self, id: &str) -> AuthResult<Option<Organization>> {
        self.read_organization("id", id).await
    }

    async fn get_organization_by_slug(&self, slug: &str) -> AuthResult<Option<Organization>> {
        self.read_organization("slug", slug).await
    }

    async fn list_organizations_by_ids(&self, ids: &[String]) -> AuthResult<Vec<Organization>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut filter = MongoPredicate::equal(
            "id",
            Bson::Array(ids.iter().cloned().map(Bson::String).collect()),
        );
        filter.operator = MongoOperator::In;
        self.operations()
            .find_many(
                MODEL,
                MongoQuery {
                    filter: &[filter],
                    limit: Some(0.0),
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn update_organization(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Organization> {
        self.update_organization_if_present(id, data)
            .await?
            .ok_or_else(|| AuthError::not_found("Organization not found"))
    }

    async fn update_organization_if_present(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        self.patch_organization_if_present(id, data).await
    }

    async fn patch_organization_if_present(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        let mut row = Document::new();
        for (field, value) in [("name", data.name), ("slug", data.slug)] {
            if let Some(value) = value {
                _ = row.insert(field, value);
            }
        }
        if let Some(logo) = data.logo {
            _ = row.insert("logo", logo.map_or(Bson::Null, Bson::String));
        }
        if let Some(metadata) = data.metadata {
            let value = match metadata {
                serde_json::Value::Object(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Null => Bson::String(to_string(&metadata)?),
                other => to_bson(&JsValue::from(other)),
            };
            _ = row.insert("metadata", value);
        }
        self.organization_fields(data.additional_fields, &mut row)
            .await?;
        self.operations()
            .update(MODEL, &[MongoPredicate::equal("id", id)], row)
            .await?
            .map(decode)
            .transpose()
    }

    async fn delete_organization(&self, id: &str) -> AuthResult<()> {
        let id = id.to_owned();
        Ok(self
            .transaction(move |mut operations| {
                let id = id.clone();
                Box::pin(async move {
                    let scoped = [MongoPredicate::equal("organizationId", id.as_str())];
                    _ = operations.delete_many("member", &scoped).await?;
                    _ = operations.delete_many("invitation", &scoped).await?;
                    operations
                        .delete(MODEL, &[MongoPredicate::equal("id", id)])
                        .await
                })
            })
            .await?)
    }

    async fn list_user_organizations(&self, user_id: &str) -> AuthResult<Vec<Organization>> {
        self.operations()
            .find_many(
                "member",
                MongoQuery {
                    filter: &[MongoPredicate::equal("userId", user_id)],
                    joins: &[MongoJoin {
                        model: MODEL,
                        from: "organizationId",
                        to: "id",
                        one: true,
                        limit: None,
                    }],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .filter_map(|mut row| match row.remove(MODEL) {
                Some(Bson::Document(organization)) => Some(decode(organization)),
                _ => None,
            })
            .collect()
    }
}
