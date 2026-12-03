use super::client::StripeApi;
use super::customer::{
    CUSTOMER_ID, create_user_customer, customer_id, customer_update, find_user_customer,
};
use super::params::post;
use alibi_core::endpoint::{EndpointCall, current_endpoint_call_context};
use alibi_core::store::{AdapterAfterHook, AdapterEvent};
use alibi_core::utils::json::JsValue;
use alibi_core::{
    AuthError, AuthResult, AuthSchema, AuthStore, HttpMethod, Organization, UserView,
};
use serde_json::{Map, Value, json};
use std::sync::Arc;

/// Customer setup callbacks for account creation.
#[async_trait::async_trait]
pub trait StripeUserCustomerHooks: Send + Sync {
    async fn create_parameters(
        &self,
        _user: &UserView,
        _call: &EndpointCall,
    ) -> AuthResult<Map<String, Value>> {
        Ok(Map::new())
    }

    async fn customer_ready(
        &self,
        _customer: &Value,
        _user: &UserView,
        _call: &EndpointCall,
    ) -> AuthResult<()> {
        Ok(())
    }
}

/// Customer setup callbacks for an organization checkout.
#[async_trait::async_trait]
pub trait StripeOrganizationCustomerHooks: Send + Sync {
    async fn create_parameters(
        &self,
        _organization: &Organization,
        _call: &EndpointCall,
    ) -> AuthResult<Map<String, Value>> {
        Ok(Map::new())
    }

    async fn customer_created(
        &self,
        _customer: &Value,
        _organization: &Organization,
        _call: &EndpointCall,
    ) -> AuthResult<()> {
        Ok(())
    }
}

pub(super) struct UserCustomerSync {
    pub api: Arc<dyn StripeApi>,
    pub create_on_signup: bool,
    pub hooks: Option<Arc<dyn StripeUserCustomerHooks>>,
}

#[async_trait::async_trait]
impl<S: AuthSchema> AdapterAfterHook<S> for UserCustomerSync {
    fn observes(&self, event: &AdapterEvent<S>) -> bool {
        match event {
            AdapterEvent::UserCreated(_) => self.create_on_signup,
            AdapterEvent::UserUpdated(_) => true,
            _ => false,
        }
    }

    async fn after_write(
        &self,
        event: &AdapterEvent<S>,
        database: &dyn AuthStore<S>,
    ) -> AuthResult<()> {
        let (record, created) = match event {
            AdapterEvent::UserCreated(user) if self.create_on_signup => (user, true),
            AdapterEvent::UserUpdated(user) => (user, false),
            _ => return Ok(()),
        };
        let Some(call) = current_endpoint_call_context() else {
            return Ok(());
        };
        let user = UserView::from(record);
        if let Err(error) = self.process(database, &call, user, created).await {
            tracing::error!(%error, "Stripe user customer synchronization failed");
        }
        Ok(())
    }
}

impl UserCustomerSync {
    async fn process<S: AuthSchema>(
        &self,
        database: &dyn AuthStore<S>,
        call: &EndpointCall,
        mut user: UserView,
        created: bool,
    ) -> AuthResult<()> {
        let store = database
            .stripe_subscriptions()
            .filter(|store| store.supports_stripe_customer_links());
        let mut linked = user
            .extension_fields
            .get(CUSTOMER_ID)
            .and_then(JsValue::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        if linked.is_none()
            && let Some(store) = store
        {
            linked = store
                .stripe_customer_id(&user.id, false)
                .await?
                .filter(|id| !id.is_empty());
        }
        if !created {
            if let Some(id) = linked {
                sync_email(self.api.as_ref(), &id, user.email.as_deref()).await?;
            }
            return Ok(());
        }
        if linked.is_some() {
            return Ok(());
        }
        let api = self.api.as_ref();
        let customer = match find_user_customer(api, &user)
            .await
            .map_err(customer_error)?
        {
            Some(customer) => customer,
            None => {
                let parameters = match &self.hooks {
                    Some(hooks) => hooks.create_parameters(&user, call).await?,
                    None => Map::new(),
                };
                let metadata = parameters
                    .get("metadata")
                    .and_then(Value::as_object)
                    .cloned();
                create_user_customer(api, &user, parameters, metadata.as_ref())
                    .await
                    .map_err(customer_error)?
            }
        };
        let id = customer_id(&customer).map_err(customer_error)?;
        if let Some(store) = store.filter(|store| !store.supports_stripe_customer_user_updates()) {
            store.link_stripe_customer(&user.id, false, id).await?;
            if let Err(error) = sync_email(api, id, user.email.as_deref()).await {
                tracing::error!(%error, "Stripe customer email synchronization failed");
            }
        } else {
            let _ = database
                .update_user_record(&user.id, customer_update(id))
                .await?;
        }
        if let Some(hooks) = &self.hooks {
            _ = user
                .extension_fields
                .insert(CUSTOMER_ID.into(), JsValue::String(id.into()));
            hooks.customer_ready(&customer, &user, call).await?;
        }
        Ok(())
    }
}

async fn sync_email(api: &dyn StripeApi, id: &str, email: Option<&str>) -> AuthResult<()> {
    let customer = api
        .request(HttpMethod::Get, &["customers", id], &[])
        .await
        .map_err(customer_error)?;
    if customer["deleted"] == true {
        tracing::warn!("Stripe customer {id} was deleted, cannot update email");
        return Ok(());
    }
    if customer["email"].as_str() != email {
        let _ = post(api, &["customers", id], &json!({"email": email}))
            .await
            .map_err(customer_error)?;
    }
    Ok(())
}

fn customer_error(error: super::StripeApiError) -> AuthError {
    tracing::error!(code = error.code, "Stripe customer request failed");
    AuthError::internal("Stripe customer request failed")
}
