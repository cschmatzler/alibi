use super::CimdMetadataValidationOptions;
use crate::oauth_provider::{OAuthClientMetadata, OAuthClientMetadataResourceFetch};
use alibi_core::store::OAuthClient;
use alibi_core::{AuthResult, CallbackContext};
use async_trait::async_trait;
use std::{fmt, sync::Arc, time::Duration};

/// Metadata fetch limits for a single discovery instance.
#[derive(Clone, Debug)]
pub struct CimdFetchPolicy {
    pub minimum_fetch_interval: Duration,
    pub maximum_concurrent_fetches: usize,
    pub maximum_concurrent_fetches_per_origin: usize,
    pub maximum_fetches_per_minute: usize,
    pub maximum_fetches_per_origin_per_minute: usize,
}

impl Default for CimdFetchPolicy {
    fn default() -> Self {
        Self {
            minimum_fetch_interval: Duration::from_secs(1),
            maximum_concurrent_fetches: 16,
            maximum_concurrent_fetches_per_origin: 4,
            maximum_fetches_per_minute: 120,
            maximum_fetches_per_origin_per_minute: 30,
        }
    }
}

/// One successful discovery reconciliation.
pub struct CimdClientEvent<'a> {
    pub client: &'a OAuthClient,
    pub previous_client: Option<&'a OAuthClient>,
    pub client_metadata_document: &'a OAuthClientMetadata,
    pub context: &'a CallbackContext,
}

/// Application policy and best-effort notifications for metadata clients.
#[async_trait]
pub trait CimdHooks: Send + Sync + fmt::Debug {
    async fn metadata_url_allowed(
        &self,
        _client_id: &str,
        _context: &CallbackContext,
    ) -> AuthResult<bool> {
        Ok(true)
    }

    async fn cross_origin_jwks_allowed(
        &self,
        _client_id: &str,
        _url: &str,
        _context: &CallbackContext,
    ) -> AuthResult<bool> {
        Ok(false)
    }

    async fn on_client_created(&self, _event: CimdClientEvent<'_>) -> AuthResult<()> {
        Ok(())
    }

    async fn on_client_refreshed(&self, _event: CimdClientEvent<'_>) -> AuthResult<()> {
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct CimdOptions {
    /// Resolve once, reject nonpublic addresses, pin the connection to the
    /// approved address, and refuse redirects. This transport also serves
    /// discovered clients' `jwks_uri` requests.
    pub fetch_client_metadata_resource: Arc<dyn OAuthClientMetadataResourceFetch>,
    pub validation: CimdMetadataValidationOptions,
    pub metadata_revalidation_interval: Duration,
    pub metadata_stale_if_error: Option<Duration>,
    pub fetch_policy: CimdFetchPolicy,
    pub max_cache_entries: usize,
    pub hooks: Option<Arc<dyn CimdHooks>>,
}

impl CimdOptions {
    #[must_use]
    pub fn new(fetch: Arc<dyn OAuthClientMetadataResourceFetch>) -> Self {
        Self {
            fetch_client_metadata_resource: fetch,
            validation: CimdMetadataValidationOptions::default(),
            metadata_revalidation_interval: Duration::from_secs(3600),
            metadata_stale_if_error: None,
            fetch_policy: CimdFetchPolicy::default(),
            max_cache_entries: 1000,
            hooks: None,
        }
    }
}
