//! Application state scoped to a logical authentication request.
use crate::utils::LockUnpoisoned as _;
use crate::{AuthError, AuthResult};
use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};

struct StateEntry {
    key: Weak<()>,
    value: Arc<dyn Any + Send + Sync>,
}

/// The map shared by a logical request and any endpoint calls it invokes.
#[derive(Clone, Default)]
pub struct RequestStateStore(Arc<Mutex<HashMap<usize, StateEntry>>>);

impl std::fmt::Debug for RequestStateStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestStateStore")
            .finish_non_exhaustive()
    }
}

impl RequestStateStore {
    /// Whether two handles refer to the same map.
    #[must_use]
    pub fn same_scope(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

tokio::task_local! { static CURRENT_REQUEST_STATE: Option<RequestStateStore>; }

#[must_use]
pub fn has_request_state() -> bool {
    CURRENT_REQUEST_STATE
        .try_with(Option::is_some)
        .unwrap_or_default()
}

/// Read the state map of the current logical request.
/// # Errors
/// Returns an error outside a request state scope.
pub fn get_current_request_state() -> AuthResult<RequestStateStore> {
    current_request_state().ok_or_else(|| AuthError::internal(
        "No request state found. Please make sure you are calling this function within a `runWithRequestState` callback.",
    ))
}

pub(crate) fn current_request_state() -> Option<RequestStateStore> {
    CURRENT_REQUEST_STATE.try_with(Clone::clone).ok().flatten()
}

/// Run a future in the supplied state scope, restoring the enclosing scope on exit.
pub async fn run_with_request_state<T>(
    state: RequestStateStore,
    future: impl Future<Output = T>,
) -> T {
    run_with_optional_request_state(Some(state), future).await
}

pub(crate) async fn run_with_optional_request_state<T>(
    state: Option<RequestStateStore>,
    future: impl Future<Output = T>,
) -> T {
    CURRENT_REQUEST_STATE.scope(state, future).await
}

/// Start a logical dispatch, reusing an existing state map when the caller supplied one.
#[doc(hidden)]
pub async fn run_with_request_state_if_missing<T>(future: impl Future<Output = T>) -> T {
    run_with_request_state(current_request_state().unwrap_or_default(), future).await
}

type StateInitializer<T> =
    dyn Fn() -> Pin<Box<dyn Future<Output = AuthResult<T>> + Send>> + Send + Sync;

/// A lazily initialized value with its own identity within each request.
pub struct RequestState<T> {
    key: Arc<()>,
    initialize: Box<StateInitializer<T>>,
}

#[must_use]
pub fn define_request_state<T, F, Fut>(initialize: F) -> RequestState<T>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = AuthResult<T>> + Send + 'static,
{
    RequestState {
        key: Arc::new(()),
        initialize: Box::new(move || Box::pin(initialize())),
    }
}

impl<T: Send + Sync + 'static> RequestState<T> {
    /// Read or initialize the value, returning a shared handle to the stored value.
    /// Concurrent initializers can run when both callers observe an empty slot.
    /// # Errors
    /// Returns an error outside a request state scope or if initialization fails.
    pub async fn get(&self) -> AuthResult<Arc<T>> {
        let store = get_current_request_state()?;
        let cached = store
            .0
            .lock_unpoisoned()
            .get(&self.index())
            .map(|entry| Arc::clone(&entry.value));
        if let Some(value) = cached {
            return Arc::downcast(value)
                .map_err(|_| AuthError::internal("Invalid request state value"));
        }
        let value = Arc::new((self.initialize)().await?);
        self.store(&store, Arc::clone(&value));
        Ok(value)
    }

    /// Store the value without calling its initializer.
    /// # Errors
    /// Returns an error outside a request state scope.
    pub fn set(&self, value: T) -> AuthResult<()> {
        self.store(&get_current_request_state()?, Arc::new(value));
        Ok(())
    }

    fn index(&self) -> usize {
        Arc::as_ptr(&self.key) as usize
    }

    fn store(&self, store: &RequestStateStore, value: Arc<T>) {
        let retired = {
            let mut entries = store.0.lock_unpoisoned();
            let expired: Vec<_> = entries
                .extract_if(|_, entry| entry.key.strong_count() == 0)
                .collect();
            let previous = entries.insert(
                self.index(),
                StateEntry {
                    key: Arc::downgrade(&self.key),
                    value,
                },
            );
            (expired, previous)
        };
        drop(retired);
    }
}
