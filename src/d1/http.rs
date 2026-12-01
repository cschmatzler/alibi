use super::{D1Binding, D1Result, D1Statement, sql_error};
use alibi_core::{AuthError, AuthResult};
use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;

/// Run statements through the Cloudflare D1 REST query endpoint.
///
/// The REST API transports string parameters. Typed positional parameters
/// are reconstructed by SQLite from their bound text representations.
pub struct D1HttpBinding {
    client: reqwest::Client,
    target: url::Url,
    authorization: HeaderValue,
}

#[derive(Serialize)]
struct RestStatement {
    sql: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    params: Vec<String>,
}

impl TryFrom<D1Statement> for RestStatement {
    type Error = AuthError;

    fn try_from(statement: D1Statement) -> AuthResult<Self> {
        let arguments = statement
            .params
            .into_iter()
            .map(rest_argument)
            .collect::<AuthResult<Vec<_>>>()?;
        let sql = if arguments
            .iter()
            .any(|argument| argument.conversion.is_some())
        {
            convert_parameters(&statement.sql, &arguments)?
        } else {
            statement.sql
        };
        Ok(Self {
            sql,
            params: arguments
                .into_iter()
                .map(|argument| argument.text)
                .collect(),
        })
    }
}

struct Argument {
    text: String,
    conversion: Option<Conversion>,
}

#[derive(Clone, Copy)]
enum Conversion {
    Scalar,
    Bytes,
}

fn rest_argument(value: Value) -> AuthResult<Argument> {
    let (text, conversion) = match value {
        Value::String(text) => (text, None),
        Value::Null | Value::Bool(_) | Value::Number(_) => {
            (value.to_string(), Some(Conversion::Scalar))
        }
        Value::Array(values) => {
            let mut hex = String::new();
            for value in values {
                let byte = value
                    .as_u64()
                    .and_then(|byte| u8::try_from(byte).ok())
                    .ok_or_else(invalid_parameter)?;
                _ = write!(hex, "{byte:02x}");
            }
            (hex, Some(Conversion::Bytes))
        }
        Value::Object(_) => return Err(invalid_parameter()),
    };
    Ok(Argument { text, conversion })
}

fn invalid_parameter() -> AuthError {
    AuthError::bad_request("D1 parameters must be null, strings, numbers, booleans, or byte arrays")
}

fn convert_parameters(sql: &str, arguments: &[Argument]) -> AuthResult<String> {
    let bytes = sql.as_bytes();
    let mut previous = 0;
    let mut cursor = 0;
    let mut highest = 0_usize;
    let mut converted = String::new();
    while let Some(&next) = bytes.get(cursor) {
        if let Some(end) = skip_literal_or_comment(sql, cursor) {
            cursor = end;
        } else if next == b'?' {
            let start = cursor;
            cursor += 1;
            let digits = cursor;
            while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                cursor += 1;
            }
            let number = if cursor == digits {
                highest.checked_add(1)
            } else {
                sql[digits..cursor].parse::<usize>().ok()
            };
            let number = number
                .filter(|number| *number > 0 && *number <= arguments.len())
                .ok_or_else(|| {
                    AuthError::bad_request("D1 positional parameter has no bound value")
                })?;
            highest = highest.max(number);
            if let Some(conversion) = arguments[number - 1].conversion {
                converted.push_str(&sql[previous..start]);
                let placeholder = &sql[start..cursor];
                match conversion {
                    Conversion::Scalar => {
                        _ = write!(converted, "json_extract({placeholder}, '$')");
                    }
                    Conversion::Bytes => {
                        _ = write!(converted, "unhex({placeholder})");
                    }
                }
                previous = cursor;
            }
        } else if matches!(next, b':' | b'@' | b'$')
            && bytes
                .get(cursor + 1)
                .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_')
        {
            return Err(AuthError::bad_request(
                "D1 typed parameters use positional SQL placeholders",
            ));
        } else {
            cursor += 1;
        }
    }
    converted.push_str(&sql[previous..]);
    Ok(converted)
}

fn skip_literal_or_comment(sql: &str, cursor: usize) -> Option<usize> {
    let bytes = sql.as_bytes();
    if bytes[cursor..].starts_with(b"--") {
        return Some(
            bytes[cursor + 2..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |offset| cursor + 2 + offset),
        );
    }
    if bytes[cursor..].starts_with(b"/*") {
        return Some(
            bytes[cursor + 2..]
                .windows(2)
                .position(|pair| pair == b"*/")
                .map_or(bytes.len(), |offset| cursor + 4 + offset),
        );
    }
    let quote = bytes[cursor];
    if !matches!(quote, b'\'' | b'"' | b'`' | b'[') {
        return None;
    }
    let end = if quote == b'[' { b']' } else { quote };
    let mut cursor = cursor + 1;
    while let Some(&byte) = bytes.get(cursor) {
        cursor += 1;
        if byte == end {
            if end != b']' && bytes.get(cursor) == Some(&end) {
                cursor += 1;
            } else {
                break;
            }
        }
    }
    Some(cursor)
}

#[derive(Deserialize)]
struct Envelope {
    success: bool,
    #[serde(default)]
    errors: Vec<Failure>,
    result: Option<Vec<Outcome>>,
}

#[derive(Deserialize)]
struct Failure {
    code: u64,
    message: String,
}

#[derive(Deserialize)]
struct Outcome {
    success: bool,
    #[serde(flatten)]
    data: D1Result,
}

impl D1HttpBinding {
    /// Create a binding for one database using an existing HTTP client.
    pub fn new(
        client: reqwest::Client,
        account_id: &str,
        database_id: &str,
        api_token: &str,
    ) -> AuthResult<Self> {
        if account_id.is_empty() || database_id.is_empty() || api_token.is_empty() {
            return Err(AuthError::config(
                "D1 REST requires an account, database, and API token",
            ));
        }
        let mut target = url::Url::parse("https://api.cloudflare.com/client/v4/")
            .map_err(|error| AuthError::config(error.to_string()))?;
        target
            .path_segments_mut()
            .map_err(|()| AuthError::config("Invalid D1 API base URL"))?
            .pop_if_empty()
            .extend([
                "accounts",
                account_id,
                "d1",
                "database",
                database_id,
                "query",
            ]);
        let mut authorization = HeaderValue::from_str(&format!("Bearer {api_token}"))
            .map_err(|_| AuthError::config("Invalid D1 API token"))?;
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            target,
            authorization,
        })
    }

    async fn execute(&self, body: &impl Serialize, count: usize) -> AuthResult<Vec<D1Result>> {
        let response = self
            .client
            .post(self.target.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .json(body)
            .send()
            .await
            .map_err(|error| sql_error(format!("D1 transport failed: {error}")))?;
        let status = response.status();
        let outcome: Envelope = response
            .json()
            .await
            .map_err(|error| sql_error(format!("Invalid D1 response ({status}): {error}")))?;
        if !status.is_success() || !outcome.success {
            let message = outcome
                .errors
                .into_iter()
                .map(|error| format!("[{}] {}", error.code, error.message))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(sql_error(format!("D1 query failed ({status}): {message}")));
        }
        let outcomes = outcome
            .result
            .ok_or_else(|| sql_error("D1 returned no query results"))?;
        if outcomes.len() != count {
            return Err(sql_error(
                "D1 returned an unexpected number of statement results",
            ));
        }
        outcomes
            .into_iter()
            .map(|outcome| {
                if outcome.success {
                    Ok(outcome.data)
                } else {
                    Err(sql_error("A D1 statement failed"))
                }
            })
            .collect()
    }
}

#[async_trait]
impl D1Binding for D1HttpBinding {
    async fn query(&self, statement: D1Statement) -> AuthResult<D1Result> {
        let statement = RestStatement::try_from(statement)?;
        self.execute(&statement, 1)
            .await?
            .pop()
            .ok_or_else(|| sql_error("D1 returned no statement result"))
    }

    async fn batch(&self, statements: Vec<D1Statement>) -> AuthResult<Vec<D1Result>> {
        if statements.is_empty() {
            return Ok(Vec::new());
        }
        let statements = statements
            .into_iter()
            .map(RestStatement::try_from)
            .collect::<AuthResult<Vec<_>>>()?;
        #[derive(Serialize)]
        struct Batch {
            batch: Vec<RestStatement>,
        }
        let count = statements.len();
        self.execute(&Batch { batch: statements }, count).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rest_conversion_respects_numbered_parameters_and_sql_quoting() {
        let statement = D1Statement::new(
            "SELECT ?2, ?, ?1, ?2, '?40''?', \"?41\", `?42`, [?43] -- ?44\n/* ?45 */",
        )
        .bind([json!("text"), json!(null), json!([0, 255])]);
        let encoded = RestStatement::try_from(statement).unwrap();
        assert_eq!(
            encoded.sql,
            "SELECT json_extract(?2, '$'), unhex(?), ?1, json_extract(?2, '$'), '?40''?', \"?41\", `?42`, [?43] -- ?44\n/* ?45 */"
        );
        assert_eq!(encoded.params, ["text", "null", "00ff"]);
    }
}
