use serde_json::{Value, json};
use std::{fs, path::Path};

const CLIENT_ID: &str = "cl_HYyOPBNtFMfHhaUn9L4QPfTZz6TP47bp";

pub(super) async fn access_token(
    client: &reqwest::Client,
    issuer: &str,
    path: &Path,
) -> Option<String> {
    let initial = super::read_json(path)?;
    let _ = configured_token(&initial)?;
    if let Some(token) = usable(&initial, now()?) {
        return Some(token.to_owned());
    }
    let path_for_lock = path.with_extension("lock");
    let _lock = tokio::task::spawn_blocking(move || {
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path_for_lock)?;
        lock.lock()?;
        Ok::<_, std::io::Error>(lock)
    })
    .await
    .ok()?
    .ok()?;
    let current = super::read_json(path)?;
    if let Some(token) = usable(&current, now()?) {
        return Some(token.to_owned());
    }
    let _ = configured_token(&current)?;
    let new_config = renew(client, issuer, &current).await;
    let observed = super::read_json(path)?;
    if observed != current {
        return usable(&observed, now()?).map(str::to_owned);
    }
    let config = new_config.unwrap_or_else(|| json!({}));
    super::write_token_file(path, &serde_json::to_vec_pretty(&config).ok()?, 0o600).ok()?;
    config.get("token")?.as_str().map(str::to_owned)
}

fn configured_token(config: &Value) -> Option<&str> {
    config
        .get("token")?
        .as_str()
        .filter(|token| !token.is_empty())
}

fn usable(config: &Value, now: f64) -> Option<&str> {
    let token = configured_token(config)?;
    if config
        .get("expiresAt")
        .and_then(Value::as_f64)
        .is_some_and(|expires| expires < now)
    {
        return None;
    }
    Some(token)
}

fn now() -> Option<f64> {
    Some(std::time::UNIX_EPOCH.elapsed().ok()?.as_secs_f64().floor())
}

async fn renew(client: &reqwest::Client, issuer: &str, config: &Value) -> Option<Value> {
    let refresh_token = config
        .get("refreshToken")?
        .as_str()
        .filter(|refresh| !refresh.is_empty())?;
    let origin = reqwest::Url::parse(issuer).ok()?.origin();
    let discovery = format!("{issuer}/.well-known/openid-configuration");
    let metadata: Value = client
        .get(discovery)
        .send()
        .await
        .ok()
        .filter(|response| response.status().is_success())?
        .json()
        .await
        .ok()?;
    let endpoint = reqwest::Url::parse(metadata.get("token_endpoint")?.as_str()?).ok()?;
    if endpoint.origin() != origin
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        return None;
    }
    let response: Value = client
        .post(endpoint)
        .form(&[
            ("client_id", CLIENT_ID),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .send()
        .await
        .ok()
        .filter(|response| response.status().is_success())?
        .json()
        .await
        .ok()?;
    if response.get("token_type")?.as_str()? != "Bearer" {
        return None;
    }
    let mut result = json!({
        "token": response.get("access_token")?.as_str()?,
        "expiresAt": now()? + response.get("expires_in")?.as_f64()?,
    });
    let properties = result.as_object_mut()?;
    if let Some(next) = response
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|next| !next.is_empty())
    {
        _ = properties.insert("refreshToken".into(), Value::String(next.to_owned()));
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;

    async fn exchange(
        listener: &TcpListener,
        answer: Value,
    ) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
        let (socket, _) = listener.accept().await?;
        let mut connection = BufReader::new(socket);
        let mut request = String::new();
        _ = connection.read_line(&mut request).await?;
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if connection.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
            if let Some(length) = line.strip_prefix("content-length: ") {
                content_length = length.trim_end().parse()?;
            }
        }
        let mut body = vec![0; content_length];
        _ = connection.read_exact(&mut body).await?;
        let answer = answer.to_string();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{answer}",
            answer.len()
        );
        connection.get_mut().write_all(reply.as_bytes()).await?;
        Ok((request, body))
    }

    #[tokio::test]
    async fn cli_refresh_is_shared_by_concurrent_callers_and_persists_rotated_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let endpoint = format!("{base}/oauth/token");
        let project =
            std::env::temp_dir().join(format!("alibi-vercel-oauth-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&project)?;
        let path = project.join("auth.json");
        fs::write(
            &path,
            r#"{"token":"expired","expiresAt":100,"refreshToken":"old-refresh"}"#,
        )?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        let server = async move {
            let (discovery, _) = exchange(&listener, json!({ "token_endpoint": endpoint })).await?;
            let (refresh, body) = exchange(
                &listener,
                json!({
                    "token_type": "Bearer", "access_token": "new-access",
                    "refresh_token": "rotated-refresh", "expires_in": 3_600,
                }),
            )
            .await?;
            Ok::<_, Box<dyn std::error::Error>>((discovery, refresh, body))
        };
        let observed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                server,
                access_token(&client, &base, &path),
                access_token(&client, &base, &path),
            )
        })
        .await;
        let config = super::super::read_json(&path);
        let cleaned = fs::remove_dir_all(&project);
        let (server, first, second) = observed?;
        let (discovery, refresh, body) = server?;
        assert_eq!(
            discovery.trim_end(),
            "GET /.well-known/openid-configuration HTTP/1.1"
        );
        assert_eq!(refresh.trim_end(), "POST /oauth/token HTTP/1.1");
        assert_eq!(
            String::from_utf8(body)?,
            format!("client_id={CLIENT_ID}&grant_type=refresh_token&refresh_token=old-refresh")
        );
        assert_eq!(first.as_deref(), Some("new-access"));
        assert_eq!(first, second);
        let config = config.ok_or("could not read refreshed credentials")?;
        assert_eq!(config.get("refreshToken"), Some(&json!("rotated-refresh")));
        assert!(
            config
                .get("expiresAt")
                .and_then(Value::as_f64)
                .is_some_and(|expiry| {
                    now().is_some_and(|now| (3_595.0..=3_600.0).contains(&(expiry - now)))
                })
        );
        cleaned?;
        Ok(())
    }
}
