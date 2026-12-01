//! Adapter conformance helpers for application-owned fixture data.

mod case_insensitive;
mod fixtures;
mod suite;
mod transactions;

use alibi_core::utils::json::array_index;
pub use case_insensitive::{memory_case_insensitive_suite, verify_memory_case_insensitive};
pub use fixtures::{
    AdapterFixtureModel, AdapterFixtureRow, InsertedAdapterFixtures, generate_adapter_fixture,
    insert_adapter_fixtures,
};
use indexmap::IndexMap;
use std::future::Future;
pub use suite::{
    AdapterCaseFailure, AdapterCaseOutcome, AdapterGroupingStats, AdapterRunReport, AdapterSuite,
    AdapterSuiteContext, AdapterSuiteDriver, AdapterSuiteOptions, AdapterSuiteStats,
    run_adapter_suites,
};
pub use transactions::verify_memory_adapter_rollback;

pub type RowsByModel<Row> = IndexMap<String, Vec<Row>>;

/// Whether a cleanup callback removed a row or deferred it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupResult {
    Complete,
    Retry,
}

/// Attempt tracked models in JavaScript property order and rows in insertion order.
///
/// Return only deferred rows and rows whose cleanup failed, preserving their
/// order for the next cleanup call.
pub async fn cleanup_rows<Row, E, Fut>(
    mut tracked: RowsByModel<Row>,
    mut cleanup_row: impl FnMut(&str, &Row) -> Fut,
) -> RowsByModel<Row>
where
    Fut: Future<Output = Result<CleanupResult, E>>,
{
    tracked.sort_by_cached_key(|model, _| array_index(model).unwrap_or(u32::MAX));
    let mut retry = RowsByModel::new();
    for (model, rows) in tracked {
        let mut failed = Vec::new();
        for row in rows {
            if !matches!(cleanup_row(&model, &row).await, Ok(CleanupResult::Complete)) {
                failed.push(row);
            }
        }
        if !failed.is_empty() {
            _ = retry.insert(model, failed);
        }
    }
    retry
}
