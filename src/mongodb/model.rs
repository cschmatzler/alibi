use super::{MongoError, MongoResult};
use ::mongodb::IndexModel;
use ::mongodb::bson::{Binary, Bson, Document, Uuid, oid::ObjectId, spec::BinarySubtype};
use std::collections::BTreeMap;

/// Representation of primary keys and references to them in MongoDB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MongoIdType {
    #[default]
    ObjectId,
    Uuid,
    /// Application-owned identifiers are passed to MongoDB as supplied.
    Native,
}

impl MongoIdType {
    pub(super) fn query_value(self, value: Bson) -> MongoResult<Bson> {
        if self == Self::Native {
            return Ok(value);
        }
        match value {
            Bson::Array(values) => values
                .into_iter()
                .map(|value| self.query_scalar(value))
                .collect::<Result<_, _>>()
                .map(Bson::Array),
            other => self.query_scalar(other),
        }
    }

    fn query_scalar(self, value: Bson) -> MongoResult<Bson> {
        match value {
            Bson::Null | Bson::Undefined => Ok(value),
            Bson::String(value) => Ok(self.encode_string(value)),
            _ if self.is_id(&value) => Ok(value),
            _ => Err(MongoError::InvalidId),
        }
    }

    pub(super) fn encode_value(self, value: Bson) -> Bson {
        match value {
            Bson::String(value) => self.encode_string(value),
            Bson::Array(values) => Bson::Array(
                values
                    .into_iter()
                    .map(|value| match value {
                        Bson::String(value) => self.encode_string(value),
                        value => value,
                    })
                    .collect(),
            ),
            other => other,
        }
    }

    fn encode_string(self, value: String) -> Bson {
        let encoded = match self {
            Self::ObjectId => ObjectId::parse_str(&value).ok().map(Bson::ObjectId),
            // The Node BSON driver accepts compact and hyphenated UUIDs.
            Self::Uuid if matches!(value.len(), 32 | 36) => Uuid::parse_str(&value)
                .ok()
                .map(|uuid| Bson::Binary(Binary::from_uuid(uuid))),
            Self::Uuid | Self::Native => None,
        };
        encoded.unwrap_or(Bson::String(value))
    }

    fn is_id(self, value: &Bson) -> bool {
        match self {
            Self::ObjectId => matches!(value, Bson::ObjectId(_)),
            Self::Uuid => {
                matches!(value, Bson::Binary(binary) if binary.subtype == BinarySubtype::Uuid && binary.bytes.len() == 16)
            }
            Self::Native => true,
        }
    }

    pub(super) fn generate(self) -> Option<Bson> {
        match self {
            Self::ObjectId => Some(Bson::ObjectId(ObjectId::new())),
            Self::Uuid => Some(Bson::Binary(Binary::from_uuid(Uuid::new()))),
            Self::Native => None,
        }
    }

    pub(super) fn decode_value(value: Bson) -> Bson {
        match value {
            Bson::ObjectId(id) => Bson::String(id.to_hex()),
            Bson::Binary(binary) if binary.subtype == BinarySubtype::Uuid => {
                binary.to_uuid().map_or_else(
                    |_| Bson::Binary(binary),
                    |uuid| Bson::String(uuid.to_string()),
                )
            }
            Bson::Array(values) => {
                Bson::Array(values.into_iter().map(Self::decode_value).collect())
            }
            other => other,
        }
    }
}

/// BSON value family used when generating field indexes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MongoIndexType {
    #[default]
    String,
    Number,
    Date,
    Boolean,
    /// Arrays and JSON fields do not get automatic field indexes.
    Unindexable,
}

/// The physical name and storage properties of a logical model field.
#[derive(Clone, Debug)]
pub struct MongoField {
    pub name: String,
    pub references_id: bool,
    pub unique: bool,
    /// Request a non-unique field index when uniqueness is disabled.
    pub indexed: bool,
    /// Limit a unique index to documents carrying a value of the field's type.
    pub optional: bool,
    pub index_type: MongoIndexType,
}

impl MongoField {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            references_id: false,
            unique: false,
            indexed: false,
            optional: false,
            index_type: MongoIndexType::String,
        }
    }
}

/// A model definition. Explicit indexes use physical collection field names.
#[derive(Clone, Debug)]
pub struct MongoModel {
    pub name: String,
    pub collection: Option<String>,
    pub fields: BTreeMap<String, MongoField>,
    pub indexes: Vec<IndexModel>,
    /// Suppress generated and explicitly declared index changes for this model.
    pub disable_migrations: bool,
}

impl MongoModel {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            collection: None,
            fields: BTreeMap::new(),
            indexes: Vec::new(),
            disable_migrations: false,
        }
    }

    /// Default Better Auth collection names and core field index metadata.
    #[must_use]
    pub fn auth_defaults() -> [Self; 4] {
        let mut user = Self::new("user");
        _ = user.fields.insert(
            "email".to_owned(),
            MongoField {
                unique: true,
                ..MongoField::new("email")
            },
        );
        _ = user.fields.insert(
            "emailVerified".to_owned(),
            MongoField {
                index_type: MongoIndexType::Boolean,
                ..MongoField::new("emailVerified")
            },
        );
        let mut session = Self::new("session");
        _ = session.fields.insert(
            "token".to_owned(),
            MongoField {
                unique: true,
                ..MongoField::new("token")
            },
        );
        let relation = MongoField {
            references_id: true,
            indexed: true,
            ..MongoField::new("userId")
        };
        _ = session.fields.insert("userId".to_owned(), relation.clone());
        let mut account = Self::new("account");
        _ = account.fields.insert("userId".to_owned(), relation);
        let mut verification = Self::new("verification");
        _ = verification.fields.insert(
            "identifier".to_owned(),
            MongoField {
                indexed: true,
                ..MongoField::new("identifier")
            },
        );
        [user, session, account, verification]
    }

    /// Models used by the JWT, Passkey, and Two Factor plugins.
    #[must_use]
    pub fn security_plugin_defaults() -> [Self; 3] {
        let owner = MongoField {
            references_id: true,
            indexed: true,
            ..MongoField::new("userId")
        };
        let mut passkey = Self::new("passkey");
        _ = passkey.fields.insert("userId".to_owned(), owner.clone());
        _ = passkey.fields.insert(
            "credentialID".to_owned(),
            MongoField {
                indexed: true,
                ..MongoField::new("credentialID")
            },
        );
        let mut two_factor = Self::new("twoFactor");
        _ = two_factor.fields.insert("userId".to_owned(), owner);
        _ = two_factor.fields.insert(
            "secret".to_owned(),
            MongoField {
                indexed: true,
                ..MongoField::new("secret")
            },
        );
        [Self::new("jwks"), passkey, two_factor]
    }

    /// Model used by the Device Authorization plugin.
    #[must_use]
    pub fn device_authorization_default(use_plural: bool) -> Self {
        let mut model = Self::new("deviceCode");
        let collection = model.collection_name(use_plural);
        model.indexes = ["deviceCode", "userCode"]
            .into_iter()
            .map(|column| {
                IndexModel::builder()
                    .keys(::mongodb::bson::doc! { column: 1 })
                    .options(
                        ::mongodb::options::IndexOptions::builder()
                            .unique(true)
                            .name(super::index::field_index_name(&collection, column, true))
                            .build(),
                    )
                    .build()
            })
            .collect();
        model
    }

    /// Model used by the API Key plugin. References are polymorphic strings.
    #[must_use]
    pub fn api_key_default() -> Self {
        let mut model = Self::new("apikey");
        for field in ["configId", "referenceId", "key"] {
            _ = model.fields.insert(
                field.to_owned(),
                MongoField {
                    indexed: true,
                    ..MongoField::new(field)
                },
            );
        }
        model
    }

    /// Register the bundled API Key model with the application’s collection and field names.
    ///
    /// # Errors
    /// Rejects mappings that cannot address a top-level collection and its fields.
    pub fn api_key_with_mapping(
        layout: &alibi_core::config::ApiKeyDatabaseConfig,
    ) -> alibi_core::AuthResult<Self> {
        use alibi_core::AuthError;

        layout.validate()?;
        if layout.table_name.starts_with("system.")
            || layout.table_name.contains('$')
            || layout
                .columns
                .values()
                .any(|name| name == "_id" || name.starts_with('$') || name.contains('.'))
        {
            return Err(AuthError::config("Invalid MongoDB API key storage mapping"));
        }

        let mut model = Self::api_key_default();
        model.collection = Some(layout.table_name.clone());
        for (logical, physical) in &layout.columns {
            _ = model
                .fields
                .entry(logical.clone())
                .and_modify(|field| field.name.clone_from(physical))
                .or_insert_with(|| MongoField::new(physical));
        }
        Ok(model)
    }

    pub(super) fn collection_name(&self, plural: bool) -> String {
        let name = self.collection.as_deref().unwrap_or(&self.name);
        if plural {
            format!("{name}s")
        } else {
            name.to_owned()
        }
    }

    /// Model used by the SIWE plugin.
    #[must_use]
    pub fn wallet_address_default() -> Self {
        let mut model = Self::new("walletAddress");
        _ = model.fields.insert(
            "userId".to_owned(),
            MongoField {
                indexed: true,
                references_id: true,
                ..MongoField::new("userId")
            },
        );
        model
    }

    /// Organization, member, and invitation collections used without team extensions.
    #[must_use]
    pub fn organization_defaults() -> [Self; 3] {
        let mut organization = Self::new("organization");
        _ = organization.fields.insert(
            "slug".to_owned(),
            MongoField {
                unique: true,
                indexed: true,
                ..MongoField::new("slug")
            },
        );
        let mut member = Self::new("member");
        let mut invitation = Self::new("invitation");
        let organization_id = MongoField {
            references_id: true,
            indexed: true,
            ..MongoField::new("organizationId")
        };
        _ = member
            .fields
            .insert("organizationId".to_owned(), organization_id.clone());
        _ = invitation
            .fields
            .insert("organizationId".to_owned(), organization_id);
        _ = member.fields.insert(
            "userId".to_owned(),
            MongoField {
                references_id: true,
                indexed: true,
                ..MongoField::new("userId")
            },
        );
        _ = invitation.fields.insert(
            "inviterId".to_owned(),
            MongoField {
                references_id: true,
                ..MongoField::new("inviterId")
            },
        );
        _ = invitation.fields.insert(
            "email".to_owned(),
            MongoField {
                indexed: true,
                ..MongoField::new("email")
            },
        );
        [organization, member, invitation]
    }

    /// Organization's optional team collections.
    #[must_use]
    pub fn team_defaults() -> [Self; 2] {
        let mut team = Self::new("team");
        let mut member = Self::new("teamMember");
        for (model, name) in [(&mut team, "organizationId"), (&mut member, "teamId")] {
            _ = model.fields.insert(
                name.to_owned(),
                MongoField {
                    indexed: true,
                    references_id: true,
                    ..MongoField::new(name)
                },
            );
        }
        _ = member.fields.insert(
            "userId".to_owned(),
            MongoField {
                indexed: true,
                references_id: true,
                ..MongoField::new("userId")
            },
        );
        _ = member.fields.insert(
            "membershipKey".to_owned(),
            MongoField {
                optional: true,
                unique: true,
                ..MongoField::new("membershipKey")
            },
        );
        [team, member]
    }

    /// Organization's optional dynamic role collection.
    #[must_use]
    pub fn organization_role_default() -> Self {
        let mut model = Self::new("organizationRole");
        _ = model.fields.insert(
            "organizationId".to_owned(),
            MongoField {
                indexed: true,
                references_id: true,
                ..MongoField::new("organizationId")
            },
        );
        model
    }

    /// Model used by the enterprise SSO plugin.
    #[must_use]
    pub fn sso_provider_default() -> Self {
        let mut model = Self::new("ssoProvider");
        _ = model.fields.insert(
            "providerId".into(),
            MongoField {
                unique: true,
                ..MongoField::new("providerId")
            },
        );
        _ = model.fields.insert(
            "userId".into(),
            MongoField {
                references_id: true,
                ..MongoField::new("userId")
            },
        );
        model
    }

    /// Models from the published OAuth Provider schema.
    #[must_use]
    pub fn oauth_provider_defaults(use_plural: bool) -> [Self; 7] {
        let indexed = |name| MongoField {
            indexed: true,
            ..MongoField::new(name)
        };
        let reference = |name| MongoField {
            references_id: true,
            optional: true,
            ..indexed(name)
        };
        let unique = |name, optional| MongoField {
            unique: true,
            optional,
            ..MongoField::new(name)
        };
        let mut client = Self::new("oauthClient");
        _ = client
            .fields
            .insert("clientId".into(), unique("clientId", false));
        _ = client.fields.insert("userId".into(), reference("userId"));
        let mut resource = Self::new("oauthResource");
        _ = resource
            .fields
            .insert("identifier".into(), unique("identifier", false));
        let mut link = Self::new("oauthClientResource");
        _ = link.fields.insert("clientId".into(), indexed("clientId"));
        _ = link
            .fields
            .insert("resourceId".into(), indexed("resourceId"));
        let collection = link.collection_name(use_plural);
        link.indexes.push(
            IndexModel::builder()
                .keys(::mongodb::bson::doc! { "clientId": 1, "resourceId": 1 })
                .options(
                    ::mongodb::options::IndexOptions::builder()
                        .unique(true)
                        .name(super::index::field_index_name(
                            &collection,
                            "clientId_resourceId",
                            true,
                        ))
                        .build(),
                )
                .build(),
        );
        let mut refresh = Self::new("oauthRefreshToken");
        let mut access = Self::new("oauthAccessToken");
        for token in [&mut refresh, &mut access] {
            _ = token.fields.insert("clientId".into(), indexed("clientId"));
            _ = token
                .fields
                .insert("authorizationCodeId".into(), indexed("authorizationCodeId"));
            for name in ["userId", "sessionId"] {
                _ = token.fields.insert(name.into(), reference(name));
            }
        }
        _ = refresh
            .fields
            .insert("token".into(), unique("token", false));
        _ = access.fields.insert("token".into(), unique("token", true));
        _ = access
            .fields
            .insert("refreshId".into(), reference("refreshId"));
        let mut consent = Self::new("oauthConsent");
        _ = consent
            .fields
            .insert("clientId".into(), indexed("clientId"));
        _ = consent.fields.insert("userId".into(), reference("userId"));
        [
            client,
            resource,
            link,
            refresh,
            access,
            consent,
            Self::new("oauthClientAssertion"),
        ]
    }

    /// Subscription model from the published Stripe schema.
    #[must_use]
    pub fn stripe_subscription_default() -> Self {
        Self::new("subscription")
    }

    /// Connection, credential, and event models from the published SCIM schema.
    #[must_use]
    pub fn scim_managed_defaults(use_plural: bool) -> [Self; 3] {
        let mut connection = Self::new("scimManagedConnection");
        let mut credential = Self::new("scimManagedCredential");
        let mut event = Self::new("scimManagedConnectionEvent");
        for (model, fields) in [
            (&mut connection, &["creationRequestId", "connectionId"][..]),
            (&mut credential, &["credentialId", "activeSlotKey"][..]),
            (&mut event, &["eventKey"][..]),
        ] {
            for &field in fields {
                model.require_unique_index(field, use_plural, false);
            }
        }
        _ = connection.fields.insert(
            "provisioningDomainId".into(),
            MongoField {
                indexed: true,
                ..MongoField::new("provisioningDomainId")
            },
        );
        for model in [&mut credential, &mut event] {
            _ = model.fields.insert(
                "connectionRecordId".into(),
                MongoField {
                    indexed: true,
                    references_id: true,
                    ..MongoField::new("connectionRecordId")
                },
            );
        }
        [connection, credential, event]
    }

    /// Connection binding used for SCIM provisioning and retirement.
    #[must_use]
    pub fn scim_connection_binding_default(use_plural: bool) -> Self {
        let mut model = Self::new("scimConnectionBinding");
        _ = model.fields.insert(
            "connectionId".into(),
            MongoField {
                indexed: true,
                ..MongoField::new("connectionId")
            },
        );
        model.require_unique_index("connectionKey", use_plural, false);
        model
    }

    /// Canonical SCIM resource, identity, and projection model definitions.
    #[must_use]
    pub fn scim_resource_defaults(use_plural: bool) -> [Self; 6] {
        let mut user = Self::new("scimUser");
        let mut group = Self::new("scimGroup");
        let mut member = Self::new("scimGroupMember");
        let mut subject = Self::new("scimSubject");
        let mut tombstone = Self::new("scimIdentityTombstone");
        let mut grant = Self::new("scimProjectionGrant");
        for (model, fields) in [
            (
                &mut user,
                &["connectionUserKey", "userNameKey", "orderKey"][..],
            ),
            (&mut group, &["displayNameKey", "orderKey"][..]),
            (&mut member, &["membershipKey"][..]),
            (&mut subject, &["userId"][..]),
            (&mut tombstone, &["externalIdKey"][..]),
            (&mut grant, &["grantKey"][..]),
        ] {
            for &field in fields {
                model.require_unique_index(field, use_plural, false);
            }
        }
        for model in [&mut user, &mut group, &mut tombstone, &mut grant] {
            for field in ["connectionId", "provisioningDomainId"] {
                _ = model.fields.insert(
                    field.into(),
                    MongoField {
                        indexed: true,
                        ..MongoField::new(field)
                    },
                );
            }
        }
        for (model, fields) in [
            (&mut user, &["userId"][..]),
            (&mut grant, &["userId", "scimUserId"][..]),
            (&mut member, &["scimUserId", "groupId"][..]),
            (&mut tombstone, &["userId"][..]),
        ] {
            for &field in fields {
                _ = model.fields.insert(
                    field.into(),
                    MongoField {
                        indexed: true,
                        references_id: true,
                        ..MongoField::new(field)
                    },
                );
            }
        }
        for model in [&mut user, &mut group] {
            model.require_unique_index("externalIdKey", use_plural, true);
        }
        _ = subject.fields.insert(
            "userId".into(),
            MongoField {
                unique: true,
                references_id: true,
                ..MongoField::new("userId")
            },
        );
        _ = subject.fields.insert(
            "profileSourceId".into(),
            MongoField {
                indexed: true,
                optional: true,
                ..MongoField::new("profileSourceId")
            },
        );
        _ = member.fields.insert(
            "connectionId".into(),
            MongoField {
                indexed: true,
                ..MongoField::new("connectionId")
            },
        );
        [user, group, member, subject, tombstone, grant]
    }

    fn require_unique_index(&mut self, field: &str, use_plural: bool, optional: bool) {
        let collection = self.collection_name(use_plural);
        _ = self.fields.insert(
            field.into(),
            MongoField {
                unique: true,
                optional,
                ..MongoField::new(field)
            },
        );
        let mut options = ::mongodb::options::IndexOptions::builder()
            .unique(true)
            .name(super::index::field_index_name(&collection, field, true))
            .build();
        if optional {
            options.partial_filter_expression =
                Some(::mongodb::bson::doc! { field: { "$gte": "" } });
        }
        self.indexes.push(
            IndexModel::builder()
                .keys(::mongodb::bson::doc! { field: 1 })
                .options(options)
                .build(),
        );
    }

    pub(super) fn field_name<'a>(&'a self, field: &'a str) -> &'a str {
        match field {
            "id" | "_id" => "_id",
            _ => self
                .fields
                .get(field)
                .map_or(field, |field| field.name.as_str()),
        }
    }

    pub(super) fn field(&self, field: &str) -> Option<&MongoField> {
        self.fields.get(field).or_else(|| {
            self.fields
                .values()
                .find(|definition| definition.name == field)
        })
    }

    pub(super) fn is_id(&self, field: &str) -> bool {
        matches!(field, "id" | "_id") || self.field(field).is_some_and(|field| field.references_id)
    }

    pub(super) fn is_unique(&self, field: &str) -> bool {
        self.fields.get(field).is_some_and(|field| field.unique)
    }

    pub(super) fn encode(&self, data: Document, id_type: MongoIdType) -> Document {
        data.into_iter()
            .map(|(field, value)| {
                let value = if self.is_id(&field) {
                    id_type.encode_value(value)
                } else {
                    value
                };
                (self.field_name(&field).to_owned(), value)
            })
            .collect()
    }

    pub(super) fn decode(&self, data: Document, select: Option<&[&str]>) -> Document {
        data.into_iter()
            .filter_map(|(name, value)| {
                let logical = if name == "_id" {
                    "id"
                } else {
                    self.fields
                        .iter()
                        .find(|(_, field)| field.name == name)
                        .map_or(name.as_str(), |(logical, _)| logical.as_str())
                };
                if select.is_some_and(|fields| !fields.is_empty() && !fields.contains(&logical)) {
                    return None;
                }
                let value = if self.is_id(logical) {
                    MongoIdType::decode_value(value)
                } else {
                    value
                };
                Some((logical.to_owned(), value))
            })
            .collect()
    }
}
