use alibi::AuthResult;
use alibi::plugins::test_utils::adapter::{
    AdapterCaseOutcome, AdapterSuite, AdapterSuiteContext, AdapterSuiteDriver, AdapterSuiteOptions,
    generate_adapter_fixture, run_adapter_suites, verify_memory_adapter_rollback,
};
use alibi::store::memory::{MemoryAdapter, MemoryDatabase};
use axum::Json;
use serde_json::{Value, json};
use std::future::ready;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let suite = AdapterSuite {
        name: "transactions",
        cases: [("transaction - should rollback failing transaction", None)]
            .into_iter()
            .collect(),
        ..AdapterSuite::default()
    };
    let mut outcomes = serde_json::Map::new();
    for (mode, enabled) in [("enabled", true), ("disabled", false)] {
        let database = MemoryDatabase::new([("user".into(), vec![])].into_iter().collect());
        let mut driver = Driver {
            enabled,
            memory: MemoryAdapter::new(database),
            sequence: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
        };
        let report = run_adapter_suites(&mut driver, std::slice::from_ref(&suite)).await?;
        if let Some(failure) = report.failures.into_iter().next() {
            return Err(failure.error);
        }
        let events = driver
            .events
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        _ = outcomes.insert(mode.into(), Value::Array(events));
    }
    Ok(Json(Value::Object(outcomes)))
}

struct Driver {
    enabled: bool,
    memory: MemoryAdapter,
    sequence: AtomicUsize,
    events: Mutex<Vec<Value>>,
}

impl Driver {
    fn record(&self, event: Value) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }

    fn clean(&self) -> AuthResult<()> {
        _ = self.memory.delete_many("user", &[])?;
        self.record(json!(["cleanup", self.memory.count("user", &[])?]));
        Ok(())
    }
}

#[async_trait::async_trait]
impl AdapterSuiteDriver for Driver {
    async fn refresh_adapter(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        Ok(())
    }

    async fn migrate(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        self.record(json!(["migration"]));
        Ok(())
    }

    async fn hard_cleanup(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        self.clean()
    }

    async fn cleanup_created_rows(&mut self, _: &AdapterSuiteOptions) {}

    async fn run_case(
        &mut self,
        _: &str,
        _: &str,
        _: &mut AdapterSuiteContext<'_>,
    ) -> AuthResult<AdapterCaseOutcome> {
        let driver: &Self = self;
        verify_memory_adapter_rollback(
            self.enabled.then_some(&self.memory),
            |model| {
                let index = driver.sequence.fetch_add(1, Ordering::Relaxed) + 1;
                let id = format!("fixture-{index}");
                driver.record(json!(["generate", id]));
                ready(generate_adapter_fixture(model, Some(id.into()), |_| None))
            },
            || ready(driver.clean()),
        )
        .await
    }
}
