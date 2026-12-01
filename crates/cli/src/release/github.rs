use alibi_core::utils::json::JsString;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, LINK};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use url::Url;

const AUTHORS_QUERY: &str = "query ($owner: String!, $repo: String!, $oid: GitObjectID!) { repository(owner: $owner, name: $repo) { object(oid: $oid) { ... on Commit { authors(first: 100) { nodes { user { login } } } } } } }";

pub(super) fn parse_repository(repository: &str) -> Result<(&str, &str), String> {
    repository
        .split_once('/')
        .filter(|(owner, repo)| !owner.is_empty() && !repo.is_empty() && !repo.contains('/'))
        .ok_or_else(|| format!("Invalid GitHub repository: {repository}"))
}

pub(super) struct Reader {
    client: Client,
    base: Url,
    owner: String,
    repo: String,
}

pub(super) struct PullRequest {
    pub author: String,
    pub title: String,
    pub body: String,
    pub head_ref: String,
    pub base_ref: String,
    pub is_fork: bool,
    pub diff: JsString,
    pub labels: Vec<String>,
    pub files: Vec<String>,
}

#[derive(Deserialize)]
struct Pull {
    user: Option<User>,
    title: String,
    body: Option<String>,
    #[serde(default)]
    head: Ref,
    #[serde(default)]
    base: Ref,
    labels: Vec<Label>,
}

#[derive(Default, Deserialize)]
struct Ref {
    #[serde(rename = "ref")]
    name: String,
    repo: Option<RepositoryName>,
}

#[derive(Deserialize)]
struct RepositoryName {
    full_name: String,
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
    status: Option<String>,
    additions: Option<u64>,
    deletions: Option<u64>,
    patch: Option<String>,
}

impl File {
    fn patch_summary(&self) -> String {
        let count = |value: Option<u64>| {
            value.map_or_else(|| "undefined".into(), |value| value.to_string())
        };
        let status = self.status.as_deref().unwrap_or("undefined");
        let mut summary = format!(
            "{} ({status}, +{}/-{})",
            self.filename,
            count(self.additions),
            count(self.deletions)
        );
        if let Some(patch) = self.patch.as_deref().filter(|patch| !patch.is_empty()) {
            summary.push('\n');
            summary.push_str(patch);
        }
        summary
    }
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
        let home = format!("{}/{}", self.owner, self.repo);
        let is_fork = pull
            .head
            .repo
            .as_ref()
            .is_none_or(|repo| repo.full_name != home);
        let diff = files
            .iter()
            .map(File::patch_summary)
            .collect::<Vec<_>>()
            .join("\n\n");
        let diff = JsString::from_code_units(diff.encode_utf16().take(20_000).collect::<Vec<_>>());
        Ok(Some(PullRequest {
            body: pull.body.unwrap_or_default(),
            head_ref: pull.head.name,
            base_ref: pull.base.name,
            is_fork,
            diff,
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
            files: files.into_iter().map(|file| file.filename).collect(),
        }))
    }

    async fn files(&self, mut endpoint: Url) -> Result<Option<Vec<File>>, String> {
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
            files.extend(page);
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
        let start = Instant::now();
        let mut request = self.client.request(method.clone(), url.clone());
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        let status = response.status();
        if !status.is_success() {
            let base = self.base.as_str().trim_end_matches('/');
            let route = url.as_str().strip_prefix(base).unwrap_or(url.path());
            let request_id = response
                .headers()
                .get("x-github-request-id")
                .and_then(|value| value.to_str().ok())
                .filter(|id| !id.is_empty())
                .unwrap_or("UNKNOWN");
            eprintln!(
                "{method} {route} - {} with id {request_id} in {}ms",
                status.as_u16(),
                start.elapsed().as_millis()
            );
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let status = status.as_u16();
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
