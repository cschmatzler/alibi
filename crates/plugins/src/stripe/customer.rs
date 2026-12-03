use super::client::{StripeApi, StripeApiError};
use super::customer_hooks::StripeOrganizationCustomerHooks;
use super::params::post;
use super::stripe_error;
use super::subscriptions::{StripeReference, StripeSubscription, StripeSubscriptionStore};
use alibi_core::endpoint::EndpointCall;
use alibi_core::{
    AuthContext, AuthResult, AuthSchema, HttpMethod, UpdateOrganization, UpdateUser, UserView,
};
use serde_json::{Map, Value, json};

pub(super) const CUSTOMER_ID: &str = "stripeCustomerId";

#[expect(
    clippy::too_many_arguments,
    reason = "Customer resolution uses authorized reference and checkout context"
)]
pub(super) async fn billing_customer<S: AuthSchema>(
    client: &dyn StripeApi,
    ctx: &AuthContext<S>,
    store: &dyn StripeSubscriptionStore,
    reference: &StripeReference,
    selected: Option<&StripeSubscription>,
    metadata: Option<&Map<String, Value>>,
    call: &EndpointCall,
    hooks: Option<&dyn StripeOrganizationCustomerHooks>,
) -> AuthResult<String> {
    if let Some(id) = selected
        .and_then(|row| row.string(CUSTOMER_ID))
        .filter(|id| !id.is_empty())
    {
        return Ok(id.to_owned());
    }
    if store.supports_stripe_customer_links()
        && let Some(id) = store
            .stripe_customer_id(reference.customer_reference_id(), reference.organization)
            .await?
            .filter(|id| !id.is_empty())
    {
        return Ok(id);
    }
    if reference.organization {
        let org = ctx
            .database
            .get_organization_by_id(&reference.id)
            .await?
            .ok_or_else(|| stripe_error(400, "ORGANIZATION_NOT_FOUND", "Organization not found"))?;
        if let Some(id) = org
            .additional_fields
            .get(CUSTOMER_ID)
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            return Ok(id.to_owned());
        }
        let query = format!(
            r#"metadata["organizationId"]:"{}" AND metadata["customerType"]:"organization""#,
            search_value(&org.id),
        );
        let result = customers(client, &query, None, |customer| {
            customer["metadata"]["customerType"] == "organization"
                && customer["metadata"]["organizationId"] == org.id
        })
        .await
        .map_err(stripe_customer_error)?;
        let customer = match result {
            Some(customer) => customer,
            None => {
                let mut parameters = match hooks {
                    Some(hooks) => hooks
                        .create_parameters(&org, call)
                        .await
                        .map_err(|_| cannot_create_customer())?,
                    None => Map::new(),
                };
                parameters.retain(|key, _| {
                    !matches!(key.as_str(), "__proto__" | "constructor" | "prototype")
                });
                let metadata = protected_metadata(
                    metadata,
                    [
                        ("organizationId", org.id.as_str()),
                        ("customerType", "organization"),
                    ],
                );
                let defaults = parameters
                    .remove("metadata")
                    .and_then(|value| match value {
                        Value::Object(object) => Some(object),
                        _ => None,
                    })
                    .unwrap_or_default();
                let metadata = merge_customer_metadata(metadata, defaults);
                _ = parameters.insert("name".into(), json!(&org.name));
                _ = parameters.insert("metadata".into(), Value::Object(metadata));
                let customer = post(client, &["customers"], &Value::Object(parameters))
                    .await
                    .map_err(stripe_customer_error)?;
                if let Some(hooks) = hooks {
                    let id = customer_id(&customer).map_err(stripe_customer_error)?;
                    let mut updated = org.clone();
                    _ = updated
                        .additional_fields
                        .insert(CUSTOMER_ID.into(), json!(id));
                    hooks
                        .customer_created(&customer, &updated, call)
                        .await
                        .map_err(|_| cannot_create_customer())?;
                }
                customer
            }
        };
        let id = customer_id(&customer)
            .map_err(stripe_customer_error)?
            .to_owned();
        if store.supports_stripe_customer_links() {
            store
                .link_stripe_customer(&org.id, true, &id)
                .await
                .map_err(|_| cannot_create_customer())?;
            return Ok(id);
        }
        let patch = UpdateOrganization {
            additional_fields: [(CUSTOMER_ID.into(), json!(id).into())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let _ = ctx
            .database
            .patch_organization_if_present(&org.id, patch)
            .await
            .map_err(|_| cannot_create_customer())?;
        return Ok(id);
    }

    let user = &reference.user;
    if let Some(id) = user
        .extension_fields
        .get(CUSTOMER_ID)
        .and_then(alibi_core::utils::json::JsValue::as_str)
        .filter(|id| !id.is_empty())
    {
        return Ok(id.to_owned());
    }
    if user.email.is_none() {
        return Err(cannot_create_customer());
    }
    let found = find_user_customer(client, user)
        .await
        .map_err(stripe_customer_error)?;
    let customer = match found {
        Some(customer) => customer,
        None => create_user_customer(client, user, Map::new(), metadata)
            .await
            .map_err(stripe_customer_error)?,
    };
    let id = customer_id(&customer)
        .map_err(stripe_customer_error)?
        .to_owned();
    if store.supports_stripe_customer_links() {
        store
            .link_stripe_customer(&user.id, false, &id)
            .await
            .map_err(|_| cannot_create_customer())?;
        return Ok(id);
    }
    let _ = ctx
        .database
        .update_user(&user.id, customer_update(&id))
        .await
        .map_err(|_| cannot_create_customer())?;
    Ok(id)
}

pub(super) async fn find_user_customer(
    client: &dyn StripeApi,
    user: &UserView,
) -> Result<Option<Value>, StripeApiError> {
    let Some(email) = user.email.as_deref() else {
        return Ok(None);
    };
    let query = format!(
        r#"email:"{}" AND -metadata["customerType"]:"organization""#,
        search_value(email)
    );
    let found = customers(client, &query, Some(email), |customer| {
        customer["metadata"]["customerType"] != "organization"
    })
    .await?;
    Ok(found.filter(|customer| {
        let owner = customer["metadata"]["userId"]
            .as_str()
            .filter(|value| !value.is_empty());
        user.email_verified && owner.is_none_or(|owner| owner == user.id)
    }))
}

pub(super) async fn create_user_customer(
    client: &dyn StripeApi,
    user: &UserView,
    mut parameters: Map<String, Value>,
    metadata: Option<&Map<String, Value>>,
) -> Result<Value, StripeApiError> {
    parameters.retain(|key, _| !matches!(key.as_str(), "__proto__" | "constructor" | "prototype"));
    for (key, value) in [("name", &user.name), ("email", &user.email)] {
        if let Some(value) = value {
            _ = parameters.insert(key.into(), json!(value));
        }
    }
    let own_metadata = protected_metadata(
        metadata,
        [("userId", user.id.as_str()), ("customerType", "user")],
    );
    _ = parameters.insert("metadata".into(), Value::Object(own_metadata));
    post(client, &["customers"], &Value::Object(parameters)).await
}

pub(super) fn customer_update(id: &str) -> UpdateUser {
    UpdateUser {
        additional_fields: [(CUSTOMER_ID.into(), json!(id).into())]
            .into_iter()
            .collect(),
        ..Default::default()
    }
}

pub(super) fn protected_metadata<const N: usize>(
    input: Option<&Map<String, Value>>,
    internal: [(&str, &str); N],
) -> Map<String, Value> {
    let mut metadata = input.cloned().unwrap_or_default();
    metadata.retain(|key, _| !matches!(key.as_str(), "__proto__" | "constructor" | "prototype"));
    for (key, value) in internal {
        _ = metadata.insert(key.into(), Value::String(value.into()));
    }
    metadata
}

fn merge_customer_metadata(
    preferred: Map<String, Value>,
    mut defaults: Map<String, Value>,
) -> Map<String, Value> {
    defaults.retain(|key, _| !matches!(key.as_str(), "__proto__" | "constructor" | "prototype"));
    for (key, mut value) in preferred {
        if value.is_null() || matches!(key.as_str(), "__proto__" | "constructor" | "prototype") {
            continue;
        }
        match (&mut value, defaults.remove(&key)) {
            (Value::Object(preferred), Some(Value::Object(fallback))) => {
                *preferred = merge_customer_metadata(std::mem::take(preferred), fallback);
            }
            (Value::Array(preferred), Some(Value::Array(fallback))) => preferred.extend(fallback),
            _ => {}
        }
        _ = defaults.insert(key, value);
    }
    defaults
}

async fn customers(
    client: &dyn StripeApi,
    query: &str,
    email: Option<&str>,
    matches_customer: impl Fn(&Value) -> bool,
) -> Result<Option<Value>, StripeApiError> {
    if let Ok(response) = client
        .request(
            HttpMethod::Get,
            &["customers", "search"],
            &[("query", query), ("limit", "1")],
        )
        .await
        && !response["data"].is_null()
    {
        return Ok(response["data"]
            .as_array()
            .and_then(|rows| rows.first())
            .filter(|customer| !customer.is_null())
            .cloned());
    }

    tracing::warn!("Stripe customers.search failed, falling back to customers.list");
    let mut cursor: Option<String> = None;
    loop {
        let mut fields = vec![("limit", "100")];
        if let Some(email) = email {
            fields.push(("email", email));
        }
        if let Some(cursor) = &cursor {
            fields.push(("starting_after", cursor));
        }
        let response = client
            .request(HttpMethod::Get, &["customers"], &fields)
            .await?;
        let Some(rows) = response["data"].as_array() else {
            return Ok(None);
        };
        if let Some(found) = rows.iter().find(|customer| matches_customer(customer)) {
            return Ok(Some(found.clone()));
        }
        if response["has_more"] != true {
            return Ok(None);
        }
        let last = rows.last().and_then(|row| row["id"].as_str());
        if last.is_none() || last == cursor.as_deref() {
            return Ok(None);
        }
        cursor = last.map(str::to_owned);
    }
}

pub(super) fn customer_id(customer: &Value) -> Result<&str, StripeApiError> {
    customer["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| StripeApiError {
            message: "Stripe customer ID is missing".into(),
            code: None,
        })
}

fn search_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn cannot_create_customer() -> alibi_core::AuthError {
    stripe_error(
        400,
        "UNABLE_TO_CREATE_CUSTOMER",
        "Unable to create customer",
    )
}

fn stripe_customer_error(error: StripeApiError) -> alibi_core::AuthError {
    tracing::error!(code = error.code, "Stripe customer request failed");
    cannot_create_customer()
}
