mod refresh;

use crate::release::environment;
use alibi_core::utils::{javascript::string_to_number, json};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

const VERCEL_API_URL: &str = "https://api.vercel.com";

pub(super) async fn token(client: &reqwest::Client) -> Option<String> {
    if let Some(token) = environment("VERCEL_OIDC_TOKEN")
        && !expired(&token)?
    {
        return Some(token);
    }

    let directory = std::env::current_dir().ok()?;
    let project = linked_project(&directory)?;
    let data = data_directory()?;
    linked_token(client, VERCEL_API_URL, &project, &data).await
}

async fn linked_token(
    client: &reqwest::Client,
    base: &str,
    project: &LinkedProject,
    data: &Path,
) -> Option<String> {
    let cache = data
        .join("com.vercel.token")
        .join(format!("{}.json", project.id));
    if let Some(entry) = cached(&cache)? {
        let token = entry.get("token")?.as_str()?;
        if !expired(token)? {
            return Some(token.to_owned());
        }
    }

    let access_token = refresh::access_token(
        client,
        "https://vercel.com",
        &data.join("com.vercel.cli/auth.json"),
    )
    .await?;
    let fresh = request_project_token(client, base, project, &access_token).await?;
    let token = fresh
        .get("token")?
        .as_str()
        .filter(|token| !token.is_empty())?;
    write_cache(&cache, &fresh).ok()?;
    Some(token.to_owned())
}

fn cached(path: &Path) -> Option<Option<Value>> {
    match std::fs::read(path) {
        Ok(bytes) => json::from_slice(&bytes).ok().map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

async fn request_project_token(
    client: &reqwest::Client,
    base: &str,
    project: &LinkedProject,
    access_token: &str,
) -> Option<Value> {
    let mut url = reqwest::Url::parse(base).ok()?;
    _ = url
        .path_segments_mut()
        .ok()?
        .extend(["v1", "projects", &project.id, "token"]);
    _ = url
        .query_pairs_mut()
        .append_pair("source", "vercel-oidc-refresh");
    if let Some(team) = &project.team {
        _ = url.query_pairs_mut().append_pair("teamId", team);
    }
    client
        .post(url)
        .bearer_auth(access_token)
        .send()
        .await
        .ok()
        .filter(|response| response.status().is_success())?
        .json()
        .await
        .ok()
}

fn write_cache(path: &Path, entry: &Value) -> std::io::Result<()> {
    write_token_file(path, &serde_json::to_vec(entry)?, 0o660)
}

fn write_token_file(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::{fs, io::Write as _};
    #[cfg(not(unix))]
    let _ = mode;
    let Some(directory) = path.parent() else {
        return Err(std::io::Error::other(
            "Missing Vercel token cache directory",
        ));
    };
    let mut directories = fs::DirBuilder::new();
    _ = directories.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        _ = directories.mode(0o770);
    }
    directories.create(directory)?;
    let staging = directory.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    _ = options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        _ = options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&staging)?;
        file.write_all(content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        drop(file);
        fs::rename(&staging, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

fn expired(token: &str) -> Option<bool> {
    let (_, rest) = token.split_once('.')?;
    let (payload, signature) = rest.split_once('.')?;
    if signature.contains('.') {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = json::from_str(&String::from_utf8_lossy(&bytes)).ok()?;
    if claims.is_null() {
        return None;
    }
    let expiry = match claims.get("exp") {
        Some(Value::Number(value)) => json::number_as_f64(value),
        Some(Value::String(value)) => string_to_number(value),
        Some(Value::Bool(value)) => Some(f64::from(u8::from(*value))),
        Some(Value::Null) => Some(0.0),
        _ => None,
    };
    let now = std::time::UNIX_EPOCH.elapsed().ok()?.as_secs_f64() * 1_000.0;
    Some(expiry.is_some_and(|seconds| seconds * 1_000.0 < now.floor()))
}

struct LinkedProject {
    id: String,
    team: Option<String>,
}

fn linked_project(directory: &Path) -> Option<LinkedProject> {
    let link = directory
        .ancestors()
        .take_while(|ancestor| ancestor.parent().is_some())
        .map(|ancestor| ancestor.join(".vercel"))
        .find(|path| path.exists())?;
    let project = read_json(&link.join("project.json"))?;
    let id = project
        .get("projectId")?
        .as_str()
        .filter(|id| !id.is_empty())?;
    let mut components = Path::new(id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(component)), None) if component == id => Some(LinkedProject {
            id: id.to_owned(),
            team: project
                .get("orgId")
                .and_then(Value::as_str)
                .filter(|team| !team.is_empty())
                .map(str::to_owned),
        }),
        _ => None,
    }
}

fn read_json(path: &Path) -> Option<Value> {
    json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn data_directory() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("XDG_DATA_HOME").filter(|dir| !dir.is_empty()) {
        return Some(override_dir.into());
    }
    match std::env::consts::OS {
        "macos" => Some(std::env::home_dir()?.join("Library/Application Support")),
        "linux" => Some(std::env::home_dir()?.join(".local/share")),
        "windows" => std::env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    #[tokio::test]
    async fn uses_the_cli_access_token_to_request_and_cache_a_project_token()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let response = serde_json::json!({ "token": "e30.eyJleHAiOjQxMDI0NDQ4MDB9.signature", "environment": "preview" });
        let body = response.to_string();
        let server = async move {
            let (socket, _) = listener.accept().await?;
            let mut socket = BufReader::new(socket);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                if socket.read_line(&mut line).await? == 0 || line == "\r\n" {
                    break;
                }
                headers.push(line);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.get_mut().write_all(response.as_bytes()).await?;
            Ok::<_, std::io::Error>(headers)
        };
        let project = LinkedProject {
            id: "prj_fixture".into(),
            team: Some("team_fixture".into()),
        };
        let client = reqwest::Client::builder().no_proxy().build()?;
        let temp =
            std::env::temp_dir().join(format!("alibi-vercel-proof-{}", uuid::Uuid::new_v4()));
        let path = temp.join("com.vercel.token/prj_fixture.json");
        let auth = temp.join("com.vercel.cli");
        std::fs::create_dir_all(&auth)?;
        std::fs::write(auth.join("auth.json"), r#"{"token":"cli-fixture"}"#)?;
        write_cache(
            &path,
            &serde_json::json!({ "token": "e30.eyJleHAiOjF9.expired" }),
        )?;
        let request = linked_token(&client, &base, &project, &temp);
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(request, server)
        })
        .await;
        let cached = read_json(&path);
        let reused = linked_token(&client, &base, &project, &temp).await;
        let cleaned = std::fs::remove_dir_all(&temp);
        let (token, headers) = received?;
        let headers = headers?;
        assert_eq!(
            headers.first().map(String::as_str),
            Some(
                "POST /v1/projects/prj_fixture/token?source=vercel-oidc-refresh&teamId=team_fixture HTTP/1.1\r\n"
            )
        );
        assert!(
            headers
                .iter()
                .any(|header| header == "authorization: Bearer cli-fixture\r\n")
        );
        assert_eq!(
            token.as_deref(),
            response.get("token").and_then(Value::as_str)
        );
        assert_eq!(reused, token);
        assert_eq!(cached, Some(response));
        cleaned?;
        Ok(())
    }
}
