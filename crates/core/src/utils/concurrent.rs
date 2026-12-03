//! Ordered mapping with bounded concurrency and detached in-flight operations.

#[doc(hidden)]
pub use crate::background_tasks::OwnedTask;
use crate::background_tasks::start_owned_task_for;
use crate::{AuthError, AuthResult};
use futures_util::{StreamExt as _, stream::FuturesUnordered};
use std::future::Future;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Settings for a bounded asynchronous map.
pub struct MapConcurrentOptions<'a> {
    /// Maximum number of in-flight operations. Fractional values round down
    /// and values below one, including NaN, run one mapper at a time.
    pub concurrency: f64,
    /// Optional cancellation reason, checked before each mapper is started.
    /// A reported reason stops new work and leaves started mappers running.
    pub abort_reason: Option<&'a (dyn Fn() -> Option<AuthError> + Sync)>,
}

impl MapConcurrentOptions<'_> {
    #[must_use]
    pub const fn new(concurrency: f64) -> Self {
        Self {
            concurrency,
            abort_reason: None,
        }
    }

    fn check_cancelled(&self) -> AuthResult<()> {
        match self.abort_reason.and_then(|reason| reason()) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Poll a scoped operation once before detaching its pending work.
#[doc(hidden)]
pub async fn start_context_task_for<T: Send + 'static>(
    name: &'static str,
    operation: impl Future<Output = AuthResult<T>> + Send + 'static,
) -> AuthResult<OwnedTask<T>> {
    let endpoint = crate::endpoint::current_endpoint_call_context();
    let request = crate::hooks::current_request_hook_context();
    start_owned_task_for(name, async move {
        if let Some(endpoint) = endpoint {
            crate::endpoint::with_endpoint_call_context(endpoint, operation).await
        } else {
            crate::hooks::with_optional_request_hook_context(request, operation).await
        }
    })
    .await
}

/// Run a mapper with bounded concurrency and return results in input order.
///
/// Already started work retains the request and tracing context. It can finish
/// after this call returns an error or the caller drops the aggregate future.
///
/// # Errors
/// Returns the first observed mapper error or a cancellation reason when another
/// mapper would start. Pending mappers require an active Tokio executor.
pub async fn map_concurrent<T, R, F, Fut>(
    items: impl Iterator<Item = T> + Send,
    mapper: F,
    options: MapConcurrentOptions<'_>,
) -> AuthResult<Vec<R>>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T, usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = AuthResult<R>> + Send + 'static,
{
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "The width is floored and positive, and Rust saturates it at usize::MAX"
    )]
    let width = options.concurrency.floor().max(1.0) as usize;
    let mut items = items.enumerate().peekable();
    if items.peek().is_none() {
        return Ok(Vec::new());
    }
    options.check_cancelled()?;
    let mapper = Arc::new(mapper);
    let failed = Arc::new(AtomicBool::new(false));
    let launch = |(index, item)| {
        let mapper = Arc::clone(&mapper);
        let failed = Arc::clone(&failed);
        start_context_task_for("Concurrent mapper", async move {
            let result = mapper(item, index).await;
            if result.is_err() {
                failed.store(true, Ordering::SeqCst);
            }
            result.map(|value| (index, value))
        })
    };

    let mut pending = FuturesUnordered::<OwnedTask<(usize, R)>>::new();
    let mut results = Vec::new();
    for item in items.by_ref().take(width) {
        options.check_cancelled()?;
        let task = launch(item).await?;
        pending.push(task);
        results.push(None);
    }
    while let Some(result) = pending.next().await {
        let (index, value) = result?;
        *results
            .get_mut(index)
            .ok_or_else(|| AuthError::internal("Invalid concurrent result index"))? = Some(value);
        if !failed.load(Ordering::SeqCst)
            && let Some(item) = items.next()
        {
            options.check_cancelled()?;
            let task = launch(item).await?;
            pending.push(task);
            results.push(None);
        }
    }
    Ok(results.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::sync::Notify;

    #[tokio::test]
    async fn map_keeps_indices_and_clamps_the_number_of_running_mappers() {
        for (limit, expected) in [
            (0.0, 1),
            (-5.0, 1),
            (f64::NAN, 1),
            (0.9, 1),
            (2.5, 2),
            (100.0, 5),
            (f64::INFINITY, 5),
        ] {
            let inflight = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let map = map_concurrent(
                ['a', 'b', 'c', 'd', 'e'].into_iter(),
                {
                    let inflight = Arc::clone(&inflight);
                    let peak = Arc::clone(&peak);
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    move |item, index| {
                        let inflight = Arc::clone(&inflight);
                        let peak = Arc::clone(&peak);
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&release);
                        async move {
                            let ready = release.notified();
                            let count = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                            _ = peak.fetch_max(count, Ordering::SeqCst);
                            entered.notify_one();
                            if index < expected {
                                ready.await;
                            }
                            if index == 0 && expected > 1 {
                                tokio::task::yield_now().await;
                            }
                            _ = inflight.fetch_sub(1, Ordering::SeqCst);
                            Ok((index, item))
                        }
                    }
                },
                MapConcurrentOptions::new(limit),
            );
            let unblock = async {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while inflight.load(Ordering::SeqCst) < expected {
                        entered.notified().await;
                    }
                    release.notify_waiters();
                })
                .await
                .unwrap();
            };
            let (output, ()) = tokio::join!(map, unblock);
            assert_eq!(
                output.unwrap(),
                [(0, 'a'), (1, 'b'), (2, 'c'), (3, 'd'), (4, 'e')]
            );
            assert_eq!(peak.load(Ordering::SeqCst), expected);
        }
    }

    #[tokio::test]
    async fn map_rejects_while_an_already_started_mapper_finishes() {
        let hold = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let started = Arc::new(AtomicUsize::new(0));
        let result = map_concurrent(
            0..10,
            {
                let hold = Arc::clone(&hold);
                let finished = Arc::clone(&finished);
                let started = Arc::clone(&started);
                move |item, _| {
                    let hold = Arc::clone(&hold);
                    let finished = Arc::clone(&finished);
                    let started = Arc::clone(&started);
                    async move {
                        _ = started.fetch_add(1, Ordering::SeqCst);
                        if item == 1 {
                            return Err(AuthError::internal("rejected"));
                        }
                        hold.notified().await;
                        finished.notify_one();
                        Ok(())
                    }
                }
            },
            MapConcurrentOptions::new(2.0),
        )
        .await;
        assert!(matches!(result, Err(AuthError::Internal(message)) if message == "rejected"));
        assert_eq!(started.load(Ordering::SeqCst), 2);
        hold.notify_one();
        tokio::time::timeout(Duration::from_secs(2), finished.notified())
            .await
            .unwrap();
        assert_eq!(started.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn map_checks_cancellation_before_entering_a_mapper() {
        let cancelled = Arc::new(AtomicBool::new(true));
        let cancellation = || {
            cancelled
                .load(Ordering::SeqCst)
                .then(|| AuthError::internal("cancelled"))
        };
        let options = || MapConcurrentOptions {
            concurrency: 1.0,
            abort_reason: Some(&cancellation),
        };
        let unused = |_: usize, _| {
            std::future::ready(Err::<(), _>(AuthError::internal(
                "mapper ran after cancellation",
            )))
        };
        assert!(
            map_concurrent(std::iter::empty(), unused, options())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            map_concurrent(0..1, unused, options()).await,
            Err(AuthError::Internal(message)) if message == "cancelled",
        ));
        cancelled.store(false, Ordering::SeqCst);
        let result = map_concurrent(
            0..2,
            {
                let cancelled = Arc::clone(&cancelled);
                move |index, _| {
                    let cancelled = Arc::clone(&cancelled);
                    async move {
                        assert_eq!(index, 0);
                        cancelled.store(true, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            options(),
        )
        .await;
        assert!(matches!(result, Err(AuthError::Internal(message)) if message == "cancelled"));
    }
}
