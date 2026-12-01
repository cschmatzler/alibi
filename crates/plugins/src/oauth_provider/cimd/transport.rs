use super::super::{
    OAuthClientMetadataFetchOptions, OAuthClientMetadataFetchResponse,
    OAuthClientMetadataResourceFetch,
};
use alibi_core::{AuthError, AuthResult};
use std::net::{SocketAddr, ToSocketAddrs};
use tokio::sync::Semaphore;
use url::{Host, Url};

static DNS_LOOKUPS: Semaphore = Semaphore::const_new(16);

/// HTTPS metadata transport with public-address admission and DNS pinning.
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsPinnedCimdTransport;

#[async_trait::async_trait]
impl OAuthClientMetadataResourceFetch for DnsPinnedCimdTransport {
    async fn fetch(
        &self,
        url: &str,
        options: OAuthClientMetadataFetchOptions,
    ) -> AuthResult<OAuthClientMetadataFetchResponse> {
        let url = Url::parse(url).map_err(|_| AuthError::config("invalid CIMD metadata URL"))?;
        if url.scheme() != "https" {
            return Err(AuthError::config("CIMD transport requires an HTTPS URL"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthError::config(
                "CIMD metadata URL must not contain credentials",
            ));
        }
        if options.signal.aborted() {
            return Err(AuthError::internal("metadata request aborted"));
        }
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let hostname = url
            .host_str()
            .ok_or_else(|| AuthError::config("metadata hostname is missing"))?;
        if !crate::sso::endpoint_host::public(hostname) {
            return Err(AuthError::config(
                "metadata hostname must resolve only to public-routable addresses",
            ));
        }
        if let Some(Host::Domain(hostname)) = url.host() {
            let port = url.port_or_known_default().unwrap_or(443);
            let addresses = lookup(hostname.to_owned(), port, &options.signal).await?;
            if addresses
                .iter()
                .any(|address| !crate::sso::endpoint_host::public(&address.ip().to_string()))
            {
                return Err(AuthError::config(
                    "metadata hostname must resolve only to public-routable addresses",
                ));
            }
            client = client.resolve_to_addrs(hostname, &addresses);
        }
        let client = client
            .build()
            .map_err(|_| AuthError::internal("metadata TLS transport unavailable"))?;
        let mut request = client.get(url);
        for (name, value) in options.headers {
            if !name.eq_ignore_ascii_case("host") {
                request = request.header(name, value);
            }
        }
        let response = tokio::select! {
            biased;
            () = options.signal.cancelled() => return Err(transient_transport_error("ERR_CIMD_REQUEST_ABORTED")),
            result = request.send() => result.map_err(|error| {
                if matches!(super::super::client_jwks::transport_failure(&error, false), super::super::client_jwks::FetchFailure::Transient) {
                    transient_transport_error("UND_ERR_SOCKET")
                } else {
                    AuthError::internal("metadata request failed")
                }
            })?,
        };
        Ok(OAuthClientMetadataFetchResponse {
            response,
            redirected: false,
        })
    }
}

async fn lookup(
    hostname: String,
    port: u16,
    signal: &super::super::OAuthClientMetadataAbortSignal,
) -> AuthResult<Vec<SocketAddr>> {
    let permit = DNS_LOOKUPS.try_acquire().map_err(|_| AuthError::Api {
        status: 429,
        code: Some("ERR_CIMD_DNS_LOOKUP_LIMIT".into()),
        message: "metadata DNS lookup limit exceeded".into(),
    })?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (hostname.as_str(), port)
            .to_socket_addrs()
            .map(|values| values.collect::<Vec<_>>())
    });
    let addresses = tokio::select! {
        biased;
        () = signal.cancelled() => return Err(AuthError::internal("metadata DNS lookup aborted")),
        result = task => result
            .map_err(|_| AuthError::internal("metadata DNS lookup failed"))?
            .map_err(|_| AuthError::internal("metadata DNS lookup failed"))?,
    };
    if addresses.is_empty() {
        return Err(AuthError::internal(
            "metadata hostname returned no DNS addresses",
        ));
    }
    Ok(addresses)
}

fn transient_transport_error(code: &str) -> AuthError {
    AuthError::Api {
        status: 503,
        code: Some(code.into()),
        message: "metadata connection failed".into(),
    }
}
