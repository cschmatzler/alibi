use alibi::plugins::test_utils::adapter::{
    AdapterCaseOutcome, AdapterSuiteContext, AdapterSuiteDriver, AdapterSuiteOptions,
    generate_adapter_fixture, memory_case_insensitive_suite, run_adapter_suites,
    verify_memory_case_insensitive,
};
use alibi::store::memory::{MemoryAdapter, MemoryDatabase};
use alibi::{AuthError, AuthResult};
use axum::Json;
use serde_json::{Value, json};

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let mut driver = Driver {
        memory: MemoryAdapter::new(MemoryDatabase::new(
            [("user".into(), vec![])].into_iter().collect(),
        )),
        migrations: 0,
        generated: Vec::new(),
        cleanups: Vec::new(),
        error: None,
    };
    let report = run_adapter_suites(&mut driver, &[memory_case_insensitive_suite()]).await?;
    if let Some(failure) = report.failures.into_iter().next() {
        return Err(failure.error);
    }
    if let Some(error) = driver.error {
        return Err(error);
    }
    let stats = report
        .suites
        .first()
        .ok_or_else(|| AuthError::internal("Case-insensitive adapter suite failed to finish"))?;
    Ok(Json(json!({
        "generated": driver.generated,
        "cleanups": driver.cleanups,
        "migrations": driver.migrations,
        "stats": { "cases": stats.test_count, "migrations": stats.migration_count, "groups": stats.grouping.total_groups },
        "remaining": driver.memory.count("user", &[])?,
    })))
}

struct Driver {
    memory: MemoryAdapter,
    migrations: usize,
    generated: Vec<String>,
    cleanups: Vec<usize>,
    error: Option<AuthError>,
}

#[async_trait::async_trait]
impl AdapterSuiteDriver for Driver {
    async fn refresh_adapter(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        Ok(())
    }

    async fn migrate(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        self.migrations += 1;
        Ok(())
    }

    async fn hard_cleanup(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        _ = self.memory.delete_many("user", &[])?;
        self.cleanups.push(self.memory.count("user", &[])?);
        Ok(())
    }

    async fn cleanup_created_rows(&mut self, _: &AdapterSuiteOptions) {
        if let Err(error) = self.memory.delete_many("user", &[]) {
            _ = self.error.get_or_insert(error);
        }
    }

    async fn run_case(
        &mut self,
        _: &str,
        case: &str,
        _: &mut AdapterSuiteContext<'_>,
    ) -> AuthResult<AdapterCaseOutcome> {
        verify_memory_case_insensitive(&self.memory, case, |model| {
            let id = format!("fixture-{}", self.generated.len() + 1);
            self.generated.push(id.clone());
            generate_adapter_fixture(model, Some(id.into()), |_| None)
        })
    }
}
