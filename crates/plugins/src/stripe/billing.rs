use super::client::StripeApi;
use super::stripe_error;
use super::subscriptions::{CUSTOMER_TYPE, StripeSubscriptions};
use crate::authentication_helpers::{JsonField, JsonFieldKind};
use alibi_core::endpoint::{EndpointCall, EndpointResponse, ServerEndpoint};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthContext, AuthResult, AuthSchema, HttpMethod};
use serde::{Deserialize, Serialize};

pub(super) const PATH: &str = "/subscription/billing-portal";
pub(super) const OPERATION: &str = "createBillingPortal";

pub(super) const BODY: &[JsonField] = &[
    JsonField {
        name: "locale",
        kind: JsonFieldKind::CustomString,
        required: false,
    },
    JsonField::string("referenceId", false),
    CUSTOMER_TYPE,
    JsonField::string("returnUrl", false),
    JsonField {
        name: "disableRedirect",
        kind: JsonFieldKind::Boolean,
        required: false,
    },
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    locale: Option<String>,
    return_url: Option<String>,
    #[serde(default)]
    disable_redirect: bool,
}

/// The URL of the new Stripe billing portal session.
#[derive(Debug, Serialize, Deserialize)]
pub struct StripePortal {
    pub url: String,
    pub redirect: bool,
}

impl StripeSubscriptions {
    pub(super) async fn billing_portal<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let reference = self
            .reference(call, ctx, call.body(), "billing-portal")
            .await?;
        let body: Request = call.body_as()?;
        let target = body.return_url.as_deref().unwrap_or("/");
        check_callback_url(call, ctx, target)?;
        let store = self.store(ctx)?;
        let customer = if store.supports_stripe_customer_links() {
            store
                .stripe_customer_id(reference.customer_reference_id(), reference.organization)
                .await?
        } else if reference.organization {
            ctx.database
                .get_organization_by_id(&reference.id)
                .await?
                .and_then(|record| {
                    record
                        .additional_fields
                        .get("stripeCustomerId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
        } else {
            reference
                .user
                .extension_fields
                .get("stripeCustomerId")
                .and_then(JsValue::as_str)
                .map(str::to_owned)
        };

        let customer = match customer.filter(|customer| !customer.is_empty()) {
            Some(customer) => Some(customer),
            None => store
                .list_active_subscriptions(&reference.id, 1)
                .await?
                .into_iter()
                .find(|record| record.belongs_to(&reference.id) && record.active())
                .and_then(|record| {
                    record
                        .fields
                        .get("stripeCustomerId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                }),
        }
        .filter(|customer| !customer.is_empty());
        let customer = customer.ok_or_else(|| {
            stripe_error(
                404,
                "CUSTOMER_NOT_FOUND",
                "Stripe customer not found for this user",
            )
        })?;

        let return_url = absolute_url(ctx, target);
        let mut parameters = vec![
            ("customer", customer.as_str()),
            ("return_url", return_url.as_str()),
        ];
        if let Some(locale) = &body.locale {
            parameters.push(("locale", locale));
        }
        let error = || {
            stripe_error(
                500,
                "UNABLE_TO_CREATE_BILLING_PORTAL",
                "Unable to create billing portal session",
            )
        };
        let response = client
            .request(
                HttpMethod::Post,
                &["billing_portal", "sessions"],
                &parameters,
            )
            .await
            .map_err(|failure| {
                tracing::error!(
                    code = failure.code,
                    "Error creating Stripe billing portal session"
                );
                error()
            })?;
        let url = response
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(error)?;
        EndpointResponse::json(&StripePortal {
            url: url.into(),
            redirect: !body.disable_redirect,
        })
    }
}

pub(super) fn check_callback_url<S: AuthSchema>(
    call: &EndpointCall,
    ctx: &AuthContext<S>,
    target: &str,
) -> AuthResult<()> {
    if call.request().is_some()
        && !target.is_empty()
        && !ctx
            .config
            .origin_check_disabled_for(call.path().unwrap_or_default())
        && !ctx.config.is_redirect_target_trusted(target)
    {
        return Err(stripe_error(
            403,
            "INVALID_CALLBACK_URL",
            "Invalid callbackURL",
        ));
    }
    Ok(())
}

pub(super) fn absolute_url<S: AuthSchema>(ctx: &AuthContext<S>, target: &str) -> String {
    let has_scheme = target.split_once(':').is_some_and(|(scheme, _)| {
        scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    });
    if has_scheme {
        return target.to_owned();
    }
    let origin = url::Url::parse(&ctx.config.base_url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|_| ctx.config.base_url.trim_end_matches('/').to_owned());
    if target.starts_with('/') {
        format!("{origin}{target}")
    } else {
        format!("{origin}/{target}")
    }
}

impl super::StripePlugin {
    /// Create a billing portal session through the logical server API.
    ///
    /// # Errors
    /// Returns an error if the body cannot be serialized.
    pub fn billing_portal_endpoint(
        body: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<StripePortal>> {
        ServerEndpoint::new("stripe", OPERATION).with_body(body)
    }
}
