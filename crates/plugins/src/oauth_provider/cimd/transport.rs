use super::super::{
    OAuthClientMetadataAbortSignal, OAuthClientMetadataFetchOptions,
    OAuthClientMetadataFetchResponse, OAuthClientMetadataResourceFetch,
};
use alibi_core::{AuthError, AuthResult, Headers};
use hyper::body::{Body as _, Bytes, Frame, SizeHint};
use reqwest::ResponseBuilderExt as _;
use reqwest::header::{CONNECTION, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue, SET_COOKIE};
use std::future::Future;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::task::{Context, Poll};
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
        self.fetch_with_method(reqwest::Method::GET, url, options)
            .await
    }
}

impl DnsPinnedCimdTransport {
    /// Fetch a metadata resource with GET or HEAD using the same address checks.
    ///
    /// # Errors
    /// Rejects unsupported methods, invalid targets, and unsuccessful transports.
    pub async fn fetch_with_method(
        &self,
        method: reqwest::Method,
        url: &str,
        options: OAuthClientMetadataFetchOptions,
    ) -> AuthResult<OAuthClientMetadataFetchResponse> {
        let url = Url::parse(url).map_err(|_| AuthError::config("invalid CIMD metadata URL"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthError::config(
                "CIMD metadata URL must not contain credentials",
            ));
        }
        let mut headers = normalize_request_headers(options.headers)?;
        if url.scheme() != "https" {
            return Err(AuthError::config("CIMD transport requires an HTTPS URL"));
        }
        let method = match method.as_str() {
            name if name.eq_ignore_ascii_case("GET") => reqwest::Method::GET,
            name if name.eq_ignore_ascii_case("HEAD") => reqwest::Method::HEAD,
            _ => {
                return Err(AuthError::config(
                    "CIMD transport supports only GET and HEAD",
                ));
            }
        };
        if options.signal.aborted() {
            return Err(AuthError::internal("metadata request aborted"));
        }
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(0)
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
        headers
            .entry(CONNECTION)
            .or_insert(HeaderValue::from_static("close"));
        let request = client.request(method, url).headers(headers);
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
            response: normalize_response(response, options.signal)?,
            redirected: false,
        })
    }
}

fn normalize_request_headers(input: Headers) -> AuthResult<HeaderMap> {
    let invalid_header = || AuthError::config("invalid CIMD metadata request header");
    let mut headers: HeaderMap = HeaderMap::new();
    for (name, value) in input {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid_header())?;
        let bytes = value
            .trim_matches([' ', '\t', '\r', '\n'])
            .chars()
            .map(u8::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid_header())?;
        let value = HeaderValue::from_bytes(&bytes).map_err(|_| invalid_header())?;
        if name == HOST {
            continue;
        }
        let value = if name != SET_COOKIE
            && let Some(previous) = headers.get(&name)
        {
            let separator = if name == COOKIE { b"; " } else { b", " };
            let mut merged = previous.as_bytes().to_vec();
            merged.extend_from_slice(separator);
            merged.extend_from_slice(value.as_bytes());
            HeaderValue::from_bytes(&merged).map_err(|_| invalid_header())?
        } else {
            value
        };
        _ = headers.insert(name, value);
    }
    Ok(headers)
}

fn normalize_response(
    mut response: reqwest::Response,
    signal: OAuthClientMetadataAbortSignal,
) -> AuthResult<reqwest::Response> {
    let status = response.status().as_u16();
    validate_status(status)?;
    preserve_singleton_response_headers(response.headers_mut());
    if status != 205 {
        let (parts, body) = http::Response::from(response).into_parts();
        let body = if body.is_end_stream() {
            body
        } else {
            reqwest::Body::wrap(AbortableBody {
                body: Some(body),
                cancelled: Box::pin(async move { signal.cancelled().await }),
            })
        };
        return Ok(http::Response::from_parts(parts, body).into());
    }

    // Fetch exposes no body for 205. HTTP/1.1 still allows a message body on the wire.
    let empty = http::Response::builder()
        .url(response.url().clone())
        .body("")
        .map_err(|_| AuthError::internal("could not construct an empty metadata response"))?;
    let (mut original, _) = http::Response::from(response).into_parts();
    let (empty_parts, body) = empty.into_parts();
    original.extensions.extend(empty_parts.extensions);
    Ok(http::Response::from_parts(original, body).into())
}

/// Keep the request's abort signal in scope as the caller consumes its body.
struct AbortableBody {
    body: Option<reqwest::Body>,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
}

impl hyper::body::Body for AbortableBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let Self { body, cancelled } = &mut *self;
        let Some(inner) = body.as_mut().filter(|body| !body.is_end_stream()) else {
            return Poll::Ready(None);
        };
        if cancelled.as_mut().poll(context).is_ready() {
            *body = None;
            return Poll::Ready(Some(Err(Box::new(transient_transport_error(
                "ERR_CIMD_REQUEST_ABORTED",
            )))));
        }
        Pin::new(inner)
            .poll_frame(context)
            .map(|frame| frame.map(|value| value.map_err(Into::into)))
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), hyper::body::Body::size_hint)
    }

    fn is_end_stream(&self) -> bool {
        self.body
            .as_ref()
            .is_none_or(hyper::body::Body::is_end_stream)
    }
}

fn preserve_singleton_response_headers(headers: &mut HeaderMap) {
    // Node's IncomingMessage keeps the first field for these header names.
    for name in [
        "age",
        "authorization",
        "content-length",
        "content-type",
        "etag",
        "expires",
        "from",
        "host",
        "if-modified-since",
        "if-unmodified-since",
        "last-modified",
        "location",
        "max-forwards",
        "proxy-authorization",
        "referer",
        "retry-after",
        "server",
        "user-agent",
    ] {
        let values = headers.get_all(name);
        let mut iter = values.iter();
        if let (Some(first), Some(_)) = (iter.next(), iter.next()) {
            _ = headers.insert(name, first.clone());
        }
    }
}

fn validate_status(status: u16) -> AuthResult<()> {
    match status {
        200..=599 => Ok(()),
        101 => Err(AuthError::internal(
            "metadata server answered with a protocol upgrade",
        )),
        _ => Err(AuthError::internal(
            "metadata server returned a status outside the Fetch response range",
        )),
    }
}

async fn lookup(
    hostname: String,
    port: u16,
    signal: &super::super::OAuthClientMetadataAbortSignal,
) -> AuthResult<Vec<SocketAddr>> {
    lookup_with_limit(&DNS_LOOKUPS, signal, move || {
        (hostname.as_str(), port)
            .to_socket_addrs()
            .map(|values| values.collect())
    })
    .await
}

async fn lookup_with_limit(
    capacity: &'static Semaphore,
    signal: &super::super::OAuthClientMetadataAbortSignal,
    resolve: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> AuthResult<Vec<SocketAddr>> {
    let permit = capacity.try_acquire().map_err(|_| AuthError::Api {
        status: 429,
        code: Some("ERR_CIMD_DNS_LOOKUP_LIMIT".into()),
        message: "metadata DNS lookup limit exceeded".into(),
    })?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        resolve()
    });
    let addresses = tokio::select! {
        biased;
        () = signal.cancelled() => return Err(AuthError::Api {
            status: 503,
            code: Some("ERR_CIMD_DNS_LOOKUP_ABORTED".into()),
            message: "metadata DNS lookup aborted".into(),
        }),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_provider::client_jwks::metadata_fetch_abort_signal;
    use reqwest::Method;

    #[tokio::test]
    async fn method_validation_precedes_dns_and_preserves_get_and_head_abort() {
        let (signal, sender) = metadata_fetch_abort_signal();
        sender.send(true).unwrap();
        let options = OAuthClientMetadataFetchOptions {
            headers: alibi_core::Headers::new(),
            redirect: "manual",
            signal,
        };
        for (method, message) in [
            (Method::POST, "CIMD transport supports only GET and HEAD"),
            (Method::GET, "metadata request aborted"),
            (Method::HEAD, "metadata request aborted"),
            (
                Method::from_bytes(b"get").unwrap(),
                "metadata request aborted",
            ),
            (
                Method::from_bytes(b"Head").unwrap(),
                "metadata request aborted",
            ),
        ] {
            let error = DnsPinnedCimdTransport
                .fetch_with_method(method, "https://metadata.invalid/", options.clone())
                .await
                .unwrap_err();
            assert!(error.to_string().ends_with(message));
        }
    }

    #[tokio::test]
    async fn abandoned_dns_lookups_hold_capacity_until_the_os_work_finishes() {
        const LIMIT: usize = 16;
        static TEST_CAPACITY: Semaphore = Semaphore::const_new(LIMIT);
        let (ready, mut started) = tokio::sync::mpsc::unbounded_channel();
        let mut aborts = Vec::new();
        let mut releases = Vec::new();
        let mut callers = Vec::new();
        for _ in 0..LIMIT {
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let (signal, abort) = metadata_fetch_abort_signal();
            let ready = ready.clone();
            let caller = tokio::spawn(async move {
                lookup_with_limit(&TEST_CAPACITY, &signal, move || {
                    ready.send(()).unwrap();
                    _ = wait.recv();
                    Err(std::io::Error::other("the abandoned lookup failed"))
                })
                .await
            });
            aborts.push(abort);
            releases.push(release);
            callers.push(caller);
        }
        for _ in 0..LIMIT {
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(5), started.recv())
                    .await
                    .unwrap(),
                Some(())
            );
        }
        for abort in aborts {
            abort.send(true).unwrap();
        }
        for caller in callers {
            let failure = caller.await.unwrap().unwrap_err();
            assert!(matches!(failure, AuthError::Api { code: Some(code), .. }
                if code == "ERR_CIMD_DNS_LOOKUP_ABORTED"));
        }
        let (signal, _) = metadata_fetch_abort_signal();
        let refused = lookup_with_limit(&TEST_CAPACITY, &signal, || {
            panic!("a capacity refusal must not start another lookup");
        })
        .await
        .unwrap_err();
        assert!(matches!(refused, AuthError::Api { code: Some(code), .. }
            if code == "ERR_CIMD_DNS_LOOKUP_LIMIT"));

        drop(releases);
        drop(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                TEST_CAPACITY.acquire_many(u32::try_from(LIMIT).unwrap()),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let addresses = lookup_with_limit(&TEST_CAPACITY, &signal, || {
            Ok(vec!["8.8.8.8:443".parse().unwrap()])
        })
        .await
        .unwrap();
        assert_eq!(addresses, ["8.8.8.8:443".parse().unwrap()]);
    }

    #[test]
    fn response_statuses_follow_the_fetch_range() {
        for status in 100..=999 {
            assert_eq!(
                validate_status(status).is_ok(),
                (200..=599).contains(&status)
            );
        }
    }

    #[tokio::test]
    async fn reset_content_discards_the_body_and_retains_headers_and_url() {
        let url = Url::parse("https://metadata.invalid/").unwrap();
        let input = http::Response::builder()
            .status(205)
            .version(reqwest::Version::HTTP_11)
            .url(url.clone())
            .header("content-type", "text/first")
            .header("content-type", "text/second")
            .header("set-cookie", "first=1")
            .header("set-cookie", "second=2")
            .body("discarded")
            .unwrap();
        let response = normalize_response(input.into(), metadata_fetch_abort_signal().0).unwrap();
        assert_eq!(response.url(), &url);
        assert_eq!(response.status(), 205);
        assert_eq!(response.version(), reqwest::Version::HTTP_11);
        assert_eq!(response.headers().get_all("content-type").iter().count(), 1);
        assert_eq!(response.headers()["content-type"], "text/first");
        assert_eq!(response.headers().get_all(SET_COOKIE).iter().count(), 2);
        assert!(response.bytes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_response_body_read_wakes_when_the_request_is_aborted() {
        struct StalledBody {
            sent_first_chunk: bool,
            pending_read: Option<tokio::sync::oneshot::Sender<()>>,
        }

        impl hyper::body::Body for StalledBody {
            type Data = Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
                if self.sent_first_chunk {
                    if let Some(ready) = self.pending_read.take() {
                        _ = ready.send(());
                    }
                    return Poll::Pending;
                }
                self.sent_first_chunk = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"first")))))
            }
        }

        let (signal, abort) = metadata_fetch_abort_signal();
        let (ready, pending) = tokio::sync::oneshot::channel();
        let body = reqwest::Body::wrap(StalledBody {
            sent_first_chunk: false,
            pending_read: Some(ready),
        });
        let mut response = normalize_response(http::Response::new(body).into(), signal).unwrap();
        assert_eq!(response.chunk().await.unwrap().unwrap(), "first");

        let reader = tokio::spawn(async move { response.chunk().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap();
        abort.send(true).unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            crate::oauth_provider::client_jwks::transport_failure(&err, true),
            crate::oauth_provider::client_jwks::FetchFailure::Transient
        ));
    }

    #[test]
    fn request_headers_match_fetch_coercion_and_combining() {
        let mut input = Headers::new();
        for (name, value) in [
            ("X-Receipt", "one"),
            ("x-receipt", "\r\n café \t"),
            ("Cookie", "a=1"),
            ("cookie", "b=2"),
            ("Set-Cookie", "first=1"),
            ("set-cookie", "second=2"),
            ("Host", "configured.invalid"),
        ] {
            input.append(name, value);
        }
        let headers = normalize_request_headers(input).unwrap();
        assert_eq!(headers["x-receipt"].as_bytes(), b"one, caf\xe9");
        assert_eq!(headers[COOKIE], "a=1; b=2");
        assert_eq!(headers[SET_COOKIE], "second=2");
        assert!(!headers.contains_key(HOST));

        for invalid in ["\u{212a}", "value\nmore", "value\0"] {
            let mut input = Headers::new();
            input.append("x-receipt", invalid);
            assert!(normalize_request_headers(input).is_err());
        }
    }
}
