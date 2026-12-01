use super::{AdapterCaseOutcome, AdapterFixtureModel, AdapterFixtureRow};
use alibi_core::store::memory::{MemoryAdapter, MemoryQuery};
use alibi_core::{AuthError, AuthResult};

/// Check the published rollback case on a dedicated memory adapter.
/// Pass no adapter when transactions are unavailable and the case should be skipped.
pub async fn verify_memory_adapter_rollback<Generate, Cleanup>(
    adapter: Option<&MemoryAdapter>,
    mut generate: impl FnMut(AdapterFixtureModel) -> Generate,
    hard_cleanup: impl FnOnce() -> Cleanup,
) -> AuthResult<AdapterCaseOutcome>
where
    Generate: Future<Output = AdapterFixtureRow>,
    Cleanup: Future<Output = AuthResult<()>>,
{
    let Some(adapter) = adapter else {
        return Ok(AdapterCaseOutcome::Skipped);
    };
    let user = generate(AdapterFixtureModel::User).await;
    _ = generate(AdapterFixtureModel::User).await;
    let user = user
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    let result: AuthResult<()> = adapter
        .transaction(async move |transaction| {
            _ = transaction.create("user", user)?;
            let observed = transaction.find_many("user", MemoryQuery::default())?.len();
            if observed != 1 {
                return Err(AuthError::internal(format!(
                    "Expected one user inside the transaction, found {observed}",
                )));
            }
            Err(AuthError::internal("Simulated failure"))
        })
        .await;
    match result {
        Err(AuthError::Internal(message)) if message == "Simulated failure" => (),
        Err(error) => return Err(error),
        Ok(()) => return Err(AuthError::internal("The failing transaction committed")),
    }
    let remaining = adapter.find_many("user", MemoryQuery::default())?.len();
    hard_cleanup().await?;
    if remaining != 0 {
        return Err(AuthError::internal(format!(
            "Expected no users after rollback, found {remaining}",
        )));
    }
    Ok(AdapterCaseOutcome::Passed)
}
