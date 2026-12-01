use alibi_core::{AuthError, AuthResult, HttpMethod};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::Value;
use url::Url;

const STRIPE_API_VERSION: &str = "2026-11-18.endive";

/// Error returned by the Stripe API or its transport.
#[derive(Debug)]
pub struct StripeApiError {
    pub code: Option<String>,
    pub message: String,
}

impl std::fmt::Display for StripeApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StripeApiError {}

/// Per-request Stripe configuration returned by the checkout callback.
#[derive(Clone, Debug, Default)]
pub struct StripeRequestOptions {
    pub idempotency_key: Option<String>,
    pub stripe_account: Option<String>,
    pub stripe_context: Option<String>,
    pub api_version: Option<String>,
    pub timeout: Option<std::time::Duration>,
}

/// Requests made by the Stripe plugin. Path segments exclude the API version.
#[async_trait::async_trait]
pub trait StripeApi: Send + Sync {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, StripeApiError>;

    async fn request_with_options(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
        _options: &StripeRequestOptions,
    ) -> Result<Value, StripeApiError> {
        self.request(method, path, parameters).await
    }
}

/// HTTP client for Stripe's public API.
pub struct StripeHttpClient {
    client: reqwest::Client,
}

impl StripeHttpClient {
    /// Construct a client using a Stripe secret key.
    ///
    /// # Errors
    /// Returns an error if the key or HTTP client configuration is invalid.
    pub fn new(api_key: &str) -> AuthResult<Self> {
        if api_key.is_empty() {
            return Err(AuthError::config("Stripe API key is required"));
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .map_err(|_| AuthError::config("Invalid Stripe API key"))?;
        authorization.set_sensitive(true);
        let mut headers = HeaderMap::new();
        _ = headers.insert(AUTHORIZATION, authorization);
        _ = headers.insert(
            "stripe-version",
            HeaderValue::from_static(STRIPE_API_VERSION),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|_| AuthError::config("Unable to initialize the Stripe API client"))?;
        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl StripeApi for StripeHttpClient {
    async fn request(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
    ) -> Result<Value, StripeApiError> {
        self.request_with_options(method, path, parameters, &StripeRequestOptions::default())
            .await
    }

    async fn request_with_options(
        &self,
        method: HttpMethod,
        path: &[&str],
        parameters: &[(&str, &str)],
        options: &StripeRequestOptions,
    ) -> Result<Value, StripeApiError> {
        let transport_error = |message: &'static str| StripeApiError {
            code: None,
            message: message.into(),
        };
        let mut url = Url::parse("https://api.stripe.com/v1")
            .map_err(|_| transport_error("Invalid Stripe API URL"))?;
        _ = url
            .path_segments_mut()
            .map_err(|()| transport_error("Invalid Stripe API URL"))?
            .extend(path);
        let mut request = match method {
            HttpMethod::Get => self.client.get(url).query(parameters),
            HttpMethod::Post => self.client.post(url).form(parameters),
            _ => return Err(transport_error("Unsupported Stripe API method")),
        };
        for (header, value) in [
            ("idempotency-key", &options.idempotency_key),
            ("stripe-account", &options.stripe_account),
            ("stripe-context", &options.stripe_context),
            ("stripe-version", &options.api_version),
        ] {
            if let Some(value) = value {
                request = request.header(header, value);
            }
        }
        if let Some(timeout) = options.timeout {
            request = request.timeout(timeout);
        }
        let response = request
            .send()
            .await
            .map_err(|_| transport_error("Stripe API request failed"))?;
        let status = response.status();
        let payload: Value = response
            .json()
            .await
            .map_err(|_| transport_error("Unable to decode the Stripe API response"))?;
        if !status.is_success() {
            let error = &payload["error"];
            return Err(StripeApiError {
                code: error["code"].as_str().map(str::to_owned),
                message: error["message"]
                    .as_str()
                    .map_or_else(|| format!("Stripe API returned {status}"), str::to_owned),
            });
        }
        Ok(payload)
    }
}
