use super::{
    CLIENT, bson_date, columns, document_metadata, equals, from_bson, optional_date, text,
};
use crate::mongodb::MongoOperations;
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::{
    CreateOAuthClientResource, CreateOAuthResource, OAuthClientResource, OAuthResource,
};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthResult, DatabaseError};
use chrono::{DateTime, Utc};
use serde_json::Value;

pub(super) const RESOURCE: &str = "oauthResource";
pub(super) const LINK: &str = "oauthClientResource";
const FIELDS: &[&str] = &[
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "policyVersion",
    "metadata",
];
const JSON_FIELDS: &[&str] = &["customClaims", "metadata"];

pub(super) fn read_resource(row: Document) -> AuthResult<OAuthResource> {
    Ok(OAuthResource {
        id: text(&row, "id")?,
        identifier: text(&row, "identifier")?,
        created_at: optional_date(&row, "createdAt")?,
        updated_at: optional_date(&row, "updatedAt")?,
        metadata: document_metadata(row, Some(FIELDS), JSON_FIELDS)?,
    })
}

pub(super) fn read_link(mut row: Document) -> AuthResult<OAuthClientResource> {
    let metadata = match row.remove("metadata") {
        Some(Bson::String(value)) => alibi_core::utils::json::parse_adapter_value(&value),
        Some(value) => from_bson(value),
        None => JsValue::Undefined,
    };
    Ok(OAuthClientResource {
        id: text(&row, "id")?,
        client_id: text(&row, "clientId")?,
        resource_id: text(&row, "resourceId")?,
        metadata,
        created_at: optional_date(&row, "createdAt")?,
    })
}

impl MongoOperations<'_> {
    pub(super) async fn insert_oauth_resource(
        &mut self,
        data: CreateOAuthResource,
    ) -> AuthResult<OAuthResource> {
        let mut row = columns(data.metadata, Some(FIELDS), JSON_FIELDS, &[])?;
        for (field, default) in [
            ("disabled", Bson::Boolean(false)),
            ("dpopBoundAccessTokensRequired", Bson::Boolean(false)),
            ("policyVersion", Bson::Int32(1)),
        ] {
            if !row.contains_key(field) {
                _ = row.insert(field, default);
            }
        }
        row.extend(doc! { "identifier": data.identifier, "createdAt": bson_date(data.created_at), "updatedAt": bson_date(data.created_at) });
        read_resource(self.create(RESOURCE, row).await?)
    }

    pub(super) async fn oauth_resource(&mut self, id: &str) -> AuthResult<Option<OAuthResource>> {
        self.oauth_row(RESOURCE, &[equals("identifier", id)])
            .await?
            .map(read_resource)
            .transpose()
    }

    pub(super) async fn patch_oauth_resource(
        &mut self,
        id: &str,
        data: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthResource>> {
        let mut row = columns(data, Some(FIELDS), JSON_FIELDS, &[])?;
        _ = row.insert("updatedAt", bson_date(updated));
        self.update(RESOURCE, &[equals("identifier", id)], row)
            .await?
            .map(read_resource)
            .transpose()
    }

    pub(super) async fn oauth_link_exists(
        &mut self,
        client: &str,
        resource: &str,
    ) -> AuthResult<bool> {
        Ok(self
            .oauth_row(
                LINK,
                &[equals("clientId", client), equals("resourceId", resource)],
            )
            .await?
            .is_some())
    }

    pub(super) async fn insert_oauth_link(
        &mut self,
        data: CreateOAuthClientResource,
    ) -> AuthResult<OAuthClientResource> {
        for (model, field, value) in [
            (CLIENT, "clientId", &data.client_id),
            (RESOURCE, "identifier", &data.resource_id),
        ] {
            if self
                .oauth_row(model, &[equals(field, value)])
                .await?
                .is_none()
            {
                return Err(DatabaseError::Constraint(
                    "Missing OAuth client resource relation".into(),
                )
                .into());
            }
        }
        let row = self
            .create(
                LINK,
                doc! { "clientId": data.client_id, "resourceId": data.resource_id,
                "createdAt": bson_date(data.created_at) },
            )
            .await?;
        read_link(row)
    }
}
