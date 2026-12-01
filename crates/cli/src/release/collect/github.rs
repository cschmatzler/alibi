use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, LINK};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use url::Url;

const AUTHORS_QUERY: &str = "query ($owner: String!, $repo: String!, $oid: GitObjectID!) { repository(owner: $owner, name: $repo) { object(oid: $oid) { ... on Commit { authors(first: 100) { nodes { user { login } } } } } } }";

pub(super) struct Reader {
    client: Client,
    base: Url,
    owner: String,
    repo: String,
}

pub(super) struct PullRequest {
    pub author: String,
    pub title: String,
    pub labels: Vec<String>,
    pub files: Vec<String>,
}

#[derive(Deserialize)]
struct Pull {
    user: Option<User>,
    title: String,
    labels: Vec<Label>,
}

#[derive(Deserialize)]
struct User {
    login: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Label {
    Text(String),
    Object { name: String },
}

#[derive(Deserialize)]
struct File {
    filename: String,
}

impl Reader {
    pub(super) fn new(
        owner: &str,
        repo: &str,
        token: &str,
        base_url: Option<&str>,
    ) -> Result<Self, String> {
        let base_url = base_url.unwrap_or("https://api.github.com");
        let base = Url::parse(&format!("{}/", base_url.trim_end_matches('/')))
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
            .ok_or_else(|| "Invalid GitHub API URL".to_owned())?;
        let mut token = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| "Invalid GitHub token".to_owned())?;
        token.set_sensitive(true);
        let headers = HeaderMap::from_iter([
            (AUTHORIZATION, token),
            (
                ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            ),
        ]);
        let client = Client::builder()
            .user_agent("better-auth-release-tooling")
            .timeout(Duration::from_secs(30))
            .default_headers(headers)
            .build()
            .map_err(|_| "Could not initialize the GitHub client".to_owned())?;
        Ok(Self {
            client,
            base,
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        })
    }

    fn endpoint(&self, path: &[&str]) -> Result<Url, String> {
        let mut url = self.base.clone();
        _ = url
            .path_segments_mut()
            .map_err(|()| "Invalid GitHub API URL".to_owned())?
            .pop_if_empty()
            .extend(path);
        Ok(url)
    }

    pub(super) async fn release(&self, tag: &str) -> Result<Option<String>, String> {
        let endpoint =
            self.endpoint(&["repos", &self.owner, &self.repo, "releases", "tags", tag])?;
        let Some(response) = self.send(Method::GET, endpoint, None).await? else {
            return Ok(None);
        };
        let body: Value = response.json().await.map_err(invalid_response)?;
        Ok(body.get("body").and_then(Value::as_str).map(str::to_owned))
    }

    pub(super) async fn pull_request(&self, number: u64) -> Result<Option<PullRequest>, String> {
        let number = number.to_string();
        let root = ["repos", &self.owner, &self.repo, "pulls", &number];
        let endpoint = self.endpoint(&root)?;
        let mut files_endpoint = self.endpoint(&[&root[..], &["files"]].concat())?;
        _ = files_endpoint
            .query_pairs_mut()
            .append_pair("per_page", "100");
        let (pull, files) = tokio::try_join!(
            self.send(Method::GET, endpoint, None),
            self.files(files_endpoint)
        )?;
        let (Some(pull), Some(files)) = (pull, files) else {
            return Ok(None);
        };
        let pull: Pull = pull.json().await.map_err(invalid_response)?;
        Ok(Some(PullRequest {
            author: pull
                .user
                .map_or_else(|| "unknown".into(), |user| user.login),
            title: pull.title,
            labels: pull
                .labels
                .into_iter()
                .map(|label| match label {
                    Label::Text(name) | Label::Object { name } => name,
                })
                .collect(),
            files,
        }))
    }

    async fn files(&self, mut endpoint: Url) -> Result<Option<Vec<String>>, String> {
        let mut files = Vec::new();
        let mut pages = std::collections::HashSet::new();
        while pages.insert(endpoint.clone()) {
            let Some(response) = self.send(Method::GET, endpoint.clone(), None).await? else {
                return Ok(None);
            };
            let next = response
                .headers()
                .get(LINK)
                .and_then(|header| header.to_str().ok())
                .and_then(|links| {
                    links.split(',').find_map(|link| {
                        let (target, attributes) = link.trim_start().split_once('>')?;
                        let target = target.strip_prefix('<')?;
                        attributes
                            .split(';')
                            .any(|attr| attr.trim() == "rel=\"next\"")
                            .then_some(target)
                    })
                })
                .map(|next| {
                    endpoint
                        .join(next)
                        .ok()
                        .filter(|url| url.origin() == self.base.origin())
                        .ok_or_else(|| "Invalid GitHub pagination URL".to_owned())
                })
                .transpose()?;
            let page: Vec<File> = response.json().await.map_err(invalid_response)?;
            files.extend(page.into_iter().map(|file| file.filename));
            let Some(next) = next else {
                return Ok(Some(files));
            };
            endpoint = next;
        }
        Err("GitHub pagination returned a repeated URL".into())
    }

    pub(super) async fn commit_authors(&self, sha: &str) -> Result<Vec<String>, String> {
        let mut endpoint = self.base.clone();
        if endpoint.path().ends_with("/api/v3/") {
            let path = endpoint.path().trim_end_matches("v3/").to_owned();
            endpoint.set_path(&path);
        }
        _ = endpoint
            .path_segments_mut()
            .map_err(|()| "Invalid GitHub API URL".to_owned())?
            .pop_if_empty()
            .push("graphql");
        let query = json!({
            "query": AUTHORS_QUERY,
            "variables": { "owner": self.owner, "repo": self.repo, "oid": sha },
        });
        let response = self
            .send(Method::POST, endpoint, Some(query))
            .await?
            .ok_or_else(|| "GitHub GraphQL request failed with status 404".to_owned())?;
        let body: Value = response.json().await.map_err(invalid_response)?;
        if let Some(message) = body.pointer("/errors/0/message").and_then(Value::as_str) {
            return Err(message.into());
        }
        let nodes = body
            .pointer("/data/repository/object/authors/nodes")
            .and_then(Value::as_array);
        Ok(nodes
            .into_iter()
            .flatten()
            .filter_map(|row| {
                row.pointer("/user/login")
                    .and_then(Value::as_str)
                    .filter(|login| !login.ends_with("[bot]"))
            })
            .map(str::to_owned)
            .collect())
    }

    async fn send(
        &self,
        method: Method,
        url: Url,
        body: Option<Value>,
    ) -> Result<Option<reqwest::Response>, String> {
        let mut request = self.client.request(method, url);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.json::<Value>().await.ok();
            return Err(body
                .as_ref()
                .and_then(|body| body.get("message"))
                .and_then(Value::as_str)
                .map_or_else(
                    || format!("GitHub request failed with status {status}"),
                    str::to_owned,
                ));
        }
        Ok(Some(response))
    }
}

fn invalid_response(error: reqwest::Error) -> String {
    format!("Invalid GitHub response: {}", error.without_url())
}
