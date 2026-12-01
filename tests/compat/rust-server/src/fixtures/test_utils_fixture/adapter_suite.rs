use alibi::plugins::test_utils::adapter::{
    AdapterCaseOutcome, AdapterSuite, AdapterSuiteContext, AdapterSuiteDriver, AdapterSuiteOptions,
    AdapterSuiteStats, run_adapter_suites,
};
use alibi::store::memory::{MemoryAdapter, MemoryDatabase};
use alibi::utils::json::JsValue;
use alibi::{AuthError, AuthResult};
use axum::Json;
use serde_json::{Value, json};

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let mut grouped = Driver::new(false);
    let suites = [
        AdapterSuite {
            name: "grouped",
            defaults: Some(opts("default")),
            cases: [
                ("first", None),
                ("a-one", Some(opts("A"))),
                ("a-two", Some(opts("A"))),
                ("disabled", Some(opts("Z"))),
                ("a-three", Some(opts("A"))),
                ("b", Some(opts("B"))),
                ("last", None),
            ]
            .into_iter()
            .collect(),
            disabled: [("disabled", true)].into_iter().collect(),
            ..Default::default()
        },
        AdapterSuite {
            name: "default disabled",
            defaults: Some(opts("skip-default")),
            always_migrate: true,
            cases: [("skipped", None), ("allowed", None)].into_iter().collect(),
            disabled: [("ALL", true), ("allowed", false)].into_iter().collect(),
        },
    ];
    verify(&mut grouped, &suites).await?;

    let mut manual = Driver::new(true);
    let suites = [AdapterSuite {
        name: "manual",
        defaults: Some(opts("D")),
        always_migrate: true,
        cases: [
            ("first", None),
            ("runtime skip", None),
            ("after skip", Some(opts("A"))),
            ("after force", Some(opts("A"))),
            ("skipped last", None),
        ]
        .into_iter()
        .collect(),
        disabled: [("skipped last", true)].into_iter().collect(),
    }];
    verify(&mut manual, &suites).await?;
    Ok(Json(
        json!({ "grouped": grouped.events, "manual": manual.events }),
    ))
}

async fn verify(driver: &mut Driver, suites: &[AdapterSuite<'_>]) -> AuthResult<()> {
    let report = run_adapter_suites(driver, suites).await?;
    if let Some(failure) = report.failures.into_iter().next() {
        return Err(failure.error);
    }
    Ok(())
}

struct Driver {
    manual: bool,
    hard_cleanups: usize,
    memory: MemoryAdapter,
    events: Vec<Value>,
}

#[async_trait::async_trait]
impl AdapterSuiteDriver for Driver {
    fn override_options(&mut self, _: &AdapterSuiteOptions) -> AdapterSuiteOptions {
        if self.manual {
            opts("O")
        } else {
            AdapterSuiteOptions::new()
        }
    }

    async fn refresh_adapter(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        Ok(())
    }

    async fn migrate(&mut self, options: &AdapterSuiteOptions) -> AuthResult<()> {
        self.events.push(json!(["migration", pick(options)]));
        Ok(())
    }

    async fn hard_cleanup(&mut self, _: &AdapterSuiteOptions) -> AuthResult<()> {
        _ = self.memory.delete_many("user", &[])?;
        self.hard_cleanups += 1;
        if self.manual {
            self.events.push(json!(["cleanup", self.count()?]));
            if self.hard_cleanups == 1 {
                return Err(AuthError::internal("intentional setup cleanup failure"));
            }
        } else {
            self.events.push(json!(["cleanup"]));
        }
        Ok(())
    }

    async fn cleanup_created_rows(&mut self, _: &AdapterSuiteOptions) {
        _ = self.memory.delete_many("user", &[]);
    }

    async fn run_case(
        &mut self,
        _: &str,
        case: &str,
        context: &mut AdapterSuiteContext<'_>,
    ) -> AuthResult<AdapterCaseOutcome> {
        if !self.manual {
            self.events
                .push(json!(["test", case, pick(context.options())]));
            return Ok(AdapterCaseOutcome::Passed);
        }
        match case {
            "first" => {
                self.events.push(json!(["first", pick(context.options())]));
                let result = context
                    .apply_options(self, Some(&opts("manual")), false)
                    .await?;
                self.events
                    .push(json!(["manual", pick(&result), pick(context.options())]));
                self.insert()?;
                self.events.push(json!(["created", self.count()?]));
            }
            "runtime skip" => {
                self.events
                    .push(json!(["second", pick(context.options()), self.count()?]));
                self.insert()?;
                return Ok(AdapterCaseOutcome::Skipped);
            }
            "after skip" => {
                self.events.push(json!([
                    "after skip",
                    pick(context.options()),
                    self.count()?
                ]));
                _ = context.apply_options(self, None, true).await?;
                self.events.push(json!(["force", pick(context.options())]));
            }
            "after force" => self.events.push(json!([
                "after force",
                pick(context.options()),
                self.count()?
            ])),
            _ => self.events.push(json!([case])),
        }
        Ok(AdapterCaseOutcome::Passed)
    }

    async fn suite_finished(&mut self, stats: &AdapterSuiteStats) {
        let groups = &stats.grouping;
        self.events.push(
            json!(["stats", stats.suite_name, stats.test_count, stats.migration_count, {
                "totalGroups": groups.total_groups,
                "averageTestsPerGroup": groups.average_tests_per_group,
                "largestGroupSize": groups.largest_group_size,
                "smallestGroupSize": groups.smallest_group_size,
                "groupsWithMultipleTests": groups.groups_with_multiple_tests,
                "totalTestsInGroups": groups.total_tests_in_groups,
            }]),
        );
    }
}

impl Driver {
    fn new(manual: bool) -> Self {
        let database = MemoryDatabase::new([("user".into(), vec![])].into_iter().collect());
        Self {
            manual,
            hard_cleanups: 0,
            memory: MemoryAdapter::new(database),
            events: Vec::new(),
        }
    }

    fn count(&self) -> AuthResult<usize> {
        self.memory.count("user", &[])
    }

    fn insert(&self) -> AuthResult<()> {
        _ = self.memory.create(
            "user",
            [("id".into(), JsValue::String("fixture".into()))]
                .into_iter()
                .collect(),
        )?;
        Ok(())
    }
}

fn opts(name: &str) -> AdapterSuiteOptions {
    [(
        "trustedOrigins".into(),
        JsValue::Array(vec![JsValue::String(name.into())]),
    )]
    .into_iter()
    .collect()
}

fn pick(options: &AdapterSuiteOptions) -> JsValue {
    options
        .get("trustedOrigins")
        .cloned()
        .unwrap_or_else(|| JsValue::Array(vec![]))
}
