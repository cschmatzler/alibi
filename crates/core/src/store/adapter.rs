//! Backend-neutral pieces shared by the bundled persistence adapters.
//!
//! Everything here is independent of the driver: hook sequencing after a
//! committed transaction, the error a vetoing hook produces, raw configured
//! field values, and timestamp parsing for string-dated plugin rows.

#[doc(hidden)]
pub mod account_write;
#[doc(hidden)]
pub mod json_metadata;
#[doc(hidden)]
pub mod member_filter;
#[doc(hidden)]
pub mod user_filter;
#[doc(hidden)]
pub mod user_write;

use crate::error::{AuthError, AuthResult};
use crate::schema::AuthSchema;
use crate::store::{DatabaseHookContext, DatabaseHooks, HookBackend};
use crate::utils::json::JsValue;
use crate::verification::VerificationSnapshot;
use chrono::{DateTime, Utc};
use std::sync::Arc;

/// The error returned when a `before_*` hook cancels an operation.
#[must_use]
pub fn cancelled_by_hook(operation: &str) -> AuthError {
    AuthError::forbidden(format!("{operation} cancelled by database hook"))
}

/// Preserve an ordinary application callback exception as an empty HTTP 500.
/// Explicit API errors retain their public status and body.
#[must_use]
pub fn callback_error(error: AuthError) -> AuthError {
    match error {
        AuthError::Internal(_) => AuthError::CallbackFailure(Box::new(error)),
        other => other,
    }
}

/// Parse an RFC 3339 timestamp of a string-dated plugin field.
///
/// # Errors
///
/// Returns a bad-request error naming `field` when the text is not RFC 3339.
pub fn parse_rfc3339(value: &str, field: &str) -> AuthResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| AuthError::bad_request(format!("Invalid RFC 3339 timestamp for {field}")))
}

/// [`parse_rfc3339`] over an optional value.
///
/// # Errors
///
/// Returns a bad-request error naming `field` when the text is not RFC 3339.
pub fn parse_optional_rfc3339(
    value: Option<&str>,
    field: &str,
) -> AuthResult<Option<DateTime<Utc>>> {
    value.map(|inner| parse_rfc3339(inner, field)).transpose()
}

/// An after-hook deferred until the enclosing auth transaction commits.
pub enum AfterHook<S: AuthSchema> {
    UserCreated(S::User),
    UserUpdated(S::User),
    UserDeleted(S::User),
    AccountCreated(S::Account),
    AccountUpdated(S::Account),
    AccountDeleted(S::Account),
    SessionCreated(S::Session),
    SessionPublication(Arc<dyn crate::session::SessionPublication>),
    SessionUpdated(S::Session),
    SessionDeleted(S::Session),
    SessionRevocation(Arc<dyn crate::store::SessionRevocation>),
    SessionRetirement {
        works: Vec<Box<dyn crate::store::SessionDeletionWork<S>>>,
        context: Arc<crate::AuthContext<S>>,
    },
    VerificationCreated(S::Verification),
    VerificationRecordCreated(VerificationSnapshot),
    VerificationDeleted(S::Verification),
}

impl<S: AuthSchema> AfterHook<S> {
    /// Invoke the matching callback on one hook.
    ///
    /// # Errors
    ///
    /// Returns the hook's error.
    pub async fn dispatch<B: HookBackend>(
        &self,
        hook: &dyn DatabaseHooks<S, B>,
        ctx: &DatabaseHookContext<'_, B>,
    ) -> AuthResult<()> {
        match self {
            Self::UserCreated(user) => hook.after_create_user(user, ctx).await,
            Self::UserUpdated(user) => hook
                .after_update_user(user, ctx)
                .await
                .map_err(callback_error),
            Self::UserDeleted(user) => hook.after_delete_user(user, ctx).await,
            Self::AccountCreated(account) => hook.after_create_account(account, ctx).await,
            Self::AccountUpdated(account) => hook.after_update_account(account, ctx).await,
            Self::AccountDeleted(account) => hook.after_delete_account(account, ctx).await,
            Self::SessionCreated(session) => hook
                .after_create_session(session, ctx)
                .await
                .map_err(callback_error),
            Self::SessionUpdated(session) => hook.after_update_session(session, ctx).await,
            Self::SessionDeleted(session) => hook.after_delete_session(session, ctx).await,
            Self::SessionRetirement { .. }
            | Self::SessionRevocation(_)
            | Self::SessionPublication(_) => Ok(()),
            Self::VerificationCreated(verification) => {
                hook.after_create_verification(verification, ctx).await
            }
            Self::VerificationRecordCreated(snapshot) => {
                hook.after_create_verification_record(snapshot, ctx).await
            }
            Self::VerificationDeleted(verification) => {
                hook.after_delete_verification(verification, ctx).await
            }
        }
    }
}

/// After-hooks recorded by writes inside an auth transaction.
///
/// Rollback drops the queue. After commit, [`run`](Self::run) replays every
/// event in operation order, invoking each registered hook per event; a hook
/// error is returned to the caller after the auth writes have committed.
pub struct AfterHookQueue<S: AuthSchema>(tokio::sync::Mutex<Vec<AfterHook<S>>>);

impl<S: AuthSchema> Default for AfterHookQueue<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: AuthSchema> AfterHookQueue<S> {
    #[must_use]
    pub const fn new() -> Self {
        Self(tokio::sync::Mutex::const_new(Vec::new()))
    }

    pub async fn push(&self, event: AfterHook<S>) {
        self.0.lock().await.push(event);
    }

    pub async fn attach_session_revocation(
        &self,
        session_ids: &[String],
        revocation: Arc<dyn crate::store::SessionRevocation>,
    ) {
        use crate::AuthSession as _;
        let mut events = self.0.lock().await;
        let index = events.iter().position(|event| matches!(event, AfterHook::SessionDeleted(session) if session_ids.iter().any(|id| id == session.id().as_ref()))).unwrap_or(events.len());
        events.insert(index, AfterHook::SessionRevocation(revocation));
    }
    /// Insert only before the matching create event, preserving preceding operations.
    pub async fn attach_session_publication(
        &self,
        session_id: &str,
        publication: Arc<dyn crate::session::SessionPublication>,
    ) -> AuthResult<()> {
        use crate::AuthSession as _;
        let mut events = self.0.lock().await;
        let index = events.iter().rposition(|event| matches!(event, AfterHook::SessionCreated(session) if session.id().as_ref() == session_id))
            .ok_or_else(|| AuthError::internal("Session publication has no matching create event"))?;
        events.insert(index, AfterHook::SessionPublication(publication));
        Ok(())
    }

    pub async fn discard_session_creation(&self, session_id: &str) -> AuthResult<()> {
        use crate::AuthSession as _;
        let mut events = self.0.lock().await;
        let index = events.iter().rposition(|event| matches!(event, AfterHook::SessionCreated(session) if session.id().as_ref() == session_id))
            .ok_or_else(|| AuthError::internal("Session mirror failure has no matching create event"))?;
        _ = events.remove(index);
        Ok(())
    }

    /// Keep plugin retirement after the selected row's application after-hooks.
    pub async fn attach_session_retirement(
        &self,
        session_id: &str,
        works: Vec<Box<dyn crate::store::SessionDeletionWork<S>>>,
        context: Arc<crate::AuthContext<S>>,
    ) {
        use crate::AuthSession as _;
        let mut events = self.0.lock().await;
        if let Some(index) = events.iter().rposition(|event| matches!(event, AfterHook::SessionDeleted(session) if session.id().as_ref() == session_id)) {
            events.insert(index + 1, AfterHook::SessionRetirement { works, context });
        }
    }

    /// Run every queued event against `hooks`, in order.
    ///
    /// # Errors
    ///
    /// Returns the first hook error.
    pub async fn run<B: HookBackend>(
        self,
        hooks: &[Arc<dyn DatabaseHooks<S, B>>],
        ctx: &DatabaseHookContext<'_, B>,
    ) -> AuthResult<()> {
        self.run_with_policy(hooks, ctx, crate::store::AfterCommitErrorPolicy::Propagate)
            .await
    }
    /// Run queued hooks, optionally reporting errors after durable commit.
    ///
    /// # Errors
    /// Returns hook errors when propagation is selected.
    pub async fn run_with_policy<B: HookBackend>(
        self,
        hooks: &[Arc<dyn DatabaseHooks<S, B>>],
        ctx: &DatabaseHookContext<'_, B>,
        policy: crate::store::AfterCommitErrorPolicy,
    ) -> AuthResult<()> {
        let mut first_error = None;
        let mut skip_ordinary_hooks = false;
        for event in self.0.into_inner() {
            if let AfterHook::SessionPublication(publication) = &event {
                publication.publish().await;
                continue;
            }
            if let AfterHook::SessionRevocation(revocation) = &event {
                if let Err(error) = revocation.revoke().await {
                    if policy == crate::store::AfterCommitErrorPolicy::Propagate
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    } else {
                        tracing::error!("Committed session revocation failed");
                    }
                }
                continue;
            }
            if skip_ordinary_hooks {
                continue;
            }
            if let AfterHook::SessionRetirement { works, context } = event {
                for work in works {
                    if let Err(error) = work.complete(&context).await {
                        if policy == crate::store::AfterCommitErrorPolicy::Propagate {
                            if first_error.is_none() {
                                first_error = Some(error);
                            } else {
                                tracing::error!("Committed session retirement failed");
                            }
                            skip_ordinary_hooks = true;
                            break;
                        } else {
                            tracing::error!("Committed session retirement failed");
                        }
                    }
                }
                continue;
            }
            for hook in hooks {
                if let Err(error) = event.dispatch(hook.as_ref(), ctx).await {
                    if policy == crate::store::AfterCommitErrorPolicy::Propagate {
                        if first_error.is_none() {
                            first_error = Some(error);
                        } else {
                            tracing::error!("Committed transaction after-hook failed");
                        }
                        skip_ordinary_hooks = true;
                        break;
                    } else {
                        tracing::error!("Committed transaction after-hook failed");
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;
    use crate::store::stateless::StatelessSchema;

    fn session(id: &str, token: &str) -> crate::SessionView {
        serde_json::from_value(serde_json::json!({
            "id":id,"token":token,"userId":"owner",
            "expiresAt":"2031-01-01T00:00:00.123Z",
            "createdAt":"2020-01-01T00:00:00.123Z",
            "updatedAt":"2020-01-01T00:00:00.123Z"
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn failed_mirror_discards_only_the_latest_matching_creation() {
        let queue = AfterHookQueue::<StatelessSchema>::new();
        queue
            .push(AfterHook::SessionDeleted(session(
                "unrelated-user",
                "unrelated-user",
            )))
            .await;
        queue
            .push(AfterHook::SessionCreated(session("same-id", "earlier")))
            .await;
        queue
            .push(AfterHook::SessionDeleted(session(
                "unrelated-account",
                "unrelated-account",
            )))
            .await;
        queue
            .push(AfterHook::SessionCreated(session("same-id", "failed")))
            .await;
        queue.discard_session_creation("same-id").await.unwrap();
        let events = queue.0.into_inner();
        assert_eq!(events.len(), 3);
        assert!(
            matches!(&events[0], AfterHook::SessionDeleted(session) if session.id == "unrelated-user")
        );
        assert!(
            matches!(&events[1], AfterHook::SessionCreated(session) if session.id == "same-id" && session.token == "earlier")
        );
        assert!(
            matches!(&events[2], AfterHook::SessionDeleted(session) if session.id == "unrelated-account")
        );
    }

    #[tokio::test]
    async fn missing_creation_is_an_error_without_discarding_other_hooks() {
        let queue = AfterHookQueue::<StatelessSchema>::new();
        queue
            .push(AfterHook::SessionCreated(session("present", "retained")))
            .await;
        let error = queue.discard_session_creation("missing").await.unwrap_err();
        assert!(error.to_string().contains("no matching create event"));
        let events = queue.0.into_inner();
        assert_eq!(events.len(), 1);
        assert!(
            matches!(&events[0], AfterHook::SessionCreated(session) if session.id == "present" && session.token == "retained")
        );
    }
}

/// A configured additional-field value before backend coercion.
///
/// JavaScript numbers that are finite integers within `i64` range bind as
/// integers so SQLite keeps INTEGER affinity; `-0` and fractions stay doubles.
#[derive(Clone, Debug, PartialEq)]
pub enum RawFieldValue {
    Null,
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(crate::utils::json::JsString),
    Json(JsValue),
    Date(DateTime<Utc>),
}

impl RawFieldValue {
    /// Convert a configured integer-backed date to its database value.
    ///
    /// # Errors
    /// Returns an error when the supplied value is neither a date, an integer, nor null.
    pub fn timestamp_millis(self) -> AuthResult<Option<i64>> {
        match self.revive_date_string() {
            Self::Date(date) => Ok(Some(date.timestamp_millis())),
            Self::Integer(millis) => Ok(Some(millis)),
            Self::Null => Ok(None),
            _ => Err(AuthError::internal(
                "field value cannot be represented by its integer date column",
            )),
        }
    }

    /// Revive representable strings only when binding a declared date field.
    #[must_use]
    pub fn revive_date_string(self) -> Self {
        if let Self::Text(value) = &self
            && let Some(date) = value
                .as_str()
                .and_then(crate::utils::datetime::parse_date_millis)
                .and_then(DateTime::from_timestamp_millis)
        {
            return Self::Date(date);
        }
        self
    }

    /// # Errors
    ///
    /// Returns an error if an object or array cannot be serialized as JSON.
    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "the range guard above makes the integer coercion exact"
    )]
    pub fn from_js(value: &JsValue) -> Result<Self, serde_json::Error> {
        Ok(match value {
            JsValue::Undefined => return Err(serde::ser::Error::custom("cannot bind undefined")),
            JsValue::Null => Self::Null,
            JsValue::Bool(value) => Self::Bool(*value),
            JsValue::Number(value)
                if value.is_finite()
                    && value.fract() == 0.0
                    && !(*value == 0.0 && value.is_sign_negative())
                    && (-9_223_372_036_854_776_000.0..9_223_372_036_854_776_000.0)
                        .contains(value) =>
            {
                Self::Integer(*value as i64)
            }
            JsValue::Number(value) => Self::Number(*value),
            JsValue::String(value) => Self::Text(value.clone()),
            JsValue::Date(value) => Self::Date(*value),
            JsValue::DateReference(date) => Self::Date(*date.value()),
            JsValue::Array(_) | JsValue::Object(_) => Self::Json(value.clone()),
        })
    }
}

/// Interpret SQLite user date output using the registered model representation.
#[doc(hidden)]
pub fn sqlite_user_date(value: JsValue, stores_millis: bool) -> JsValue {
    use crate::utils::datetime::{json_date_millis, parse_date_millis};
    let millis = if stores_millis {
        value
            .as_i64()
            .filter(|millis| (-8_640_000_000_000_000..=8_640_000_000_000_000).contains(millis))
    } else if let Some(text) = value.as_str() {
        parse_date_millis(text)
    } else {
        return value;
    };
    millis.map_or(JsValue::Null, |millis| {
        JsValue::String(json_date_millis(millis).into())
    })
}

impl From<RawFieldValue> for JsValue {
    fn from(value: RawFieldValue) -> Self {
        match value {
            RawFieldValue::Null => Self::Null,
            RawFieldValue::Bool(value) => Self::Bool(value),
            RawFieldValue::Integer(value) => Self::from(value),
            RawFieldValue::Number(value) => Self::Number(value),
            RawFieldValue::Text(value) => Self::String(value),
            RawFieldValue::Json(value) => value,
            RawFieldValue::Date(value) => Self::Date(value),
        }
    }
}
