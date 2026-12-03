//! Application observation of already running background work.
use crate::AuthResult;
use std::{future::Future, pin::Pin};

/// Completion of an already started owned task.
/// Dropping this observation does not cancel its underlying work. Applications
/// may retain and await it to keep their executor alive until work completes.
pub type BackgroundTaskCompletion = OwnedTask<()>;
pub type OwnedTask<T> = Pin<Box<dyn Future<Output = AuthResult<T>> + Send + 'static>>;

/// Application integration for deferred operations, such as platform waitUntil.
///
/// The callback receives a completion rather than a task that it must start.
/// A synchronous callback error does not cancel work already started.
pub trait BackgroundTaskHandler: Send + Sync {
    /// # Errors
    ///
    /// Returns an error if the application rejects observation of the background completion.
    fn handle(&self, completion: BackgroundTaskCompletion) -> AuthResult<()>;
}

/// Start owned work immediately and retain the initiating request/tracing context.
/// The returned observation may be dropped without cancelling pending work.
///
/// # Errors
/// Returns an error when pending work cannot be scheduled on a Tokio executor.
pub async fn start_background_task(
    operation: impl Future<Output = AuthResult<()>> + Send + 'static,
) -> AuthResult<BackgroundTaskCompletion> {
    start_background_task_for("Background task", operation).await
}

#[doc(hidden)]
pub async fn start_background_task_for(
    name: &'static str,
    operation: impl Future<Output = AuthResult<()>> + Send + 'static,
) -> AuthResult<BackgroundTaskCompletion> {
    let request_context = crate::hooks::current_request_hook_context();
    start_owned_task_for(
        name,
        crate::hooks::with_optional_request_hook_context(request_context, operation),
    )
    .await
}

pub(crate) async fn start_owned_task_for<T: Send + 'static>(
    name: &'static str,
    operation: impl Future<Output = AuthResult<T>> + Send + 'static,
) -> AuthResult<OwnedTask<T>> {
    use tracing::{Instrument, instrument::WithSubscriber};
    let state = crate::request_state::current_request_state();
    let mut work: OwnedTask<T> = Box::pin(
        crate::request_state::run_with_optional_request_state(state, operation)
            .instrument(tracing::Span::current())
            .with_current_subscriber(),
    );
    match std::future::poll_fn(|context| std::task::Poll::Ready(work.as_mut().poll(context))).await
    {
        std::task::Poll::Ready(result) => Ok(Box::pin(async move { result })),
        std::task::Poll::Pending => {
            let executor = tokio::runtime::Handle::try_current().map_err(|error| {
                crate::AuthError::internal(format!("{name} requires a Tokio executor: {error}"))
            })?;
            let running = executor.spawn(work);
            Ok(Box::pin(async move {
                running.await.map_err(|error| {
                    crate::AuthError::internal(format!("{name} failed: {error}"))
                })?
            }))
        }
    }
}
