use alibi_core::utils::json::{JsObject, JsValue, array_index};
use alibi_core::{AuthError, AuthResult};
use indexmap::IndexMap;
use std::time::{Duration, Instant};

/// Migration options grouped by the runner. Application callbacks remain in the driver.
pub type AdapterSuiteOptions = JsObject;

/// An ordered suite of adapter cases and the options used for their migrations.
#[derive(Default)]
pub struct AdapterSuite<'a> {
    pub name: &'a str,
    pub defaults: Option<AdapterSuiteOptions>,
    pub always_migrate: bool,
    pub cases: IndexMap<&'a str, Option<AdapterSuiteOptions>>,
    /// `ALL` disables all cases except names explicitly set to false.
    pub disabled: IndexMap<&'a str, bool>,
}

/// A case may ask the runner to leave tracked rows for the next case's cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterCaseOutcome {
    Passed,
    Skipped,
}

/// Statistics for groups of contiguous cases with identical migration options.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdapterGroupingStats {
    pub total_groups: usize,
    pub average_tests_per_group: f64,
    pub largest_group_size: usize,
    pub smallest_group_size: usize,
    pub groups_with_multiple_tests: usize,
    pub total_tests_in_groups: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AdapterSuiteStats {
    pub suite_name: String,
    pub test_count: usize,
    pub migration_count: usize,
    pub total_migration_time: Duration,
    pub suite_duration: Duration,
    pub grouping: AdapterGroupingStats,
}

#[derive(Debug)]
pub struct AdapterCaseFailure {
    pub suite_name: String,
    /// A missing case name identifies a suite setup failure.
    pub case_name: Option<String>,
    pub error: AuthError,
}

#[derive(Debug, Default)]
pub struct AdapterRunReport {
    pub suites: Vec<AdapterSuiteStats>,
    pub failures: Vec<AdapterCaseFailure>,
}

/// Application operations used by the adapter suite runner.
#[async_trait::async_trait]
pub trait AdapterSuiteDriver: Send {
    fn override_options(&mut self, _options: &AdapterSuiteOptions) -> AdapterSuiteOptions {
        AdapterSuiteOptions::new()
    }

    async fn refresh_adapter(&mut self, options: &AdapterSuiteOptions) -> AuthResult<()>;
    async fn migrate(&mut self, options: &AdapterSuiteOptions) -> AuthResult<()>;
    async fn hard_cleanup(&mut self, options: &AdapterSuiteOptions) -> AuthResult<()>;
    async fn cleanup_created_rows(&mut self, options: &AdapterSuiteOptions);

    fn reset_debug_logs(&mut self) {}
    fn print_debug_logs(&mut self) {}

    async fn run_case(
        &mut self,
        suite: &str,
        case: &str,
        context: &mut AdapterSuiteContext<'_>,
    ) -> AuthResult<AdapterCaseOutcome>;

    async fn suite_finished(&mut self, _stats: &AdapterSuiteStats) {}
    async fn finished(&mut self) -> AuthResult<()> {
        Ok(())
    }
}

pub struct AdapterSuiteContext<'a> {
    defaults: Option<&'a AdapterSuiteOptions>,
    always_migrate: bool,
    applied: Option<AdapterSuiteOptions>,
    options: &'a mut AdapterSuiteOptions,
    migration_count: usize,
    total_migration_time: Duration,
}

impl AdapterSuiteContext<'_> {
    #[must_use]
    pub fn options(&self) -> &AdapterSuiteOptions {
        self.options
    }

    /// Apply case options on top of the suite defaults, then the driver overrides.
    /// Returns the merged case options before overrides.
    pub async fn apply_options(
        &mut self,
        driver: &mut impl AdapterSuiteDriver,
        options: Option<&AdapterSuiteOptions>,
        force_migrate: bool,
    ) -> AuthResult<AdapterSuiteOptions> {
        let final_options = self.resolve_options(options);
        if force_migrate || self.applied.as_ref() != Some(&final_options) {
            driver.refresh_adapter(self.options).await?;
            *self.options = final_options.clone();
            let overrides = driver.override_options(self.options);
            merge_options(self.options, &overrides);
            driver.refresh_adapter(self.options).await?;
            if self.always_migrate || force_migrate {
                let start = Instant::now();
                driver.migrate(self.options).await?;
                self.total_migration_time += start.elapsed();
                self.migration_count += 1;
                driver.refresh_adapter(self.options).await?;
            }
        }
        self.applied = Some(final_options.clone());
        Ok(final_options)
    }

    fn resolve_options(&self, options: Option<&AdapterSuiteOptions>) -> AdapterSuiteOptions {
        let mut resolved = self.defaults.cloned().unwrap_or_default();
        if let Some(options) = options {
            merge_options(&mut resolved, options);
        }
        resolved
    }

    pub async fn hard_cleanup(&mut self, driver: &mut impl AdapterSuiteDriver) -> AuthResult<()> {
        hard_cleanup(driver, self.options).await
    }
}

/// Run custom cases, keeping application options across suites and collecting case failures.
pub async fn run_adapter_suites(
    driver: &mut impl AdapterSuiteDriver,
    suites: &[AdapterSuite<'_>],
) -> AuthResult<AdapterRunReport> {
    let mut options = driver.override_options(&AdapterSuiteOptions::new());
    driver.refresh_adapter(&options).await?;
    let startup = driver.migrate(&options).await;
    let mut report = AdapterRunReport::default();
    if startup.is_ok() {
        for suite in suites {
            run_suite(driver, suite, &mut options, &mut report).await;
        }
    }
    let cleanup = hard_cleanup(driver, &options).await;
    if cleanup.is_ok() {
        driver.finished().await?;
    }
    startup?;
    cleanup?;
    Ok(report)
}

async fn hard_cleanup(
    driver: &mut impl AdapterSuiteDriver,
    options: &AdapterSuiteOptions,
) -> AuthResult<()> {
    driver.refresh_adapter(options).await?;
    driver.hard_cleanup(options).await?;
    driver.refresh_adapter(options).await
}

async fn run_suite(
    driver: &mut impl AdapterSuiteDriver,
    suite: &AdapterSuite<'_>,
    options: &mut AdapterSuiteOptions,
    report: &mut AdapterRunReport,
) {
    let start = Instant::now();
    let mut context = AdapterSuiteContext {
        defaults: suite.defaults.as_ref(),
        always_migrate: suite.always_migrate,
        applied: None,
        options,
        migration_count: 0,
        total_migration_time: Duration::ZERO,
    };
    let all_disabled = suite.disabled.get("ALL").copied().unwrap_or_default();
    // As with the published runner, a failed suite header cleanup does not stop its cases.
    _ = context.hard_cleanup(driver).await;
    if let Some(defaults) = context.defaults.filter(|_| !all_disabled)
        && let Err(error) = context
            .apply_options(driver, Some(defaults), suite.always_migrate)
            .await
    {
        report.failures.push(case_failure(suite, None, error));
    }

    let mut cases: Vec<_> = suite.cases.iter().collect();
    cases.sort_by_cached_key(|(name, _)| array_index(name).unwrap_or(u32::MAX));
    let mut groups = Vec::new();
    let mut previous_group = None;
    let mut previous_enabled = None;
    let mut test_count = 0;
    for (index, (&name, migration)) in cases.iter().copied().enumerate() {
        let disabled = suite.disabled.get(name).copied().unwrap_or(all_disabled);
        if let Some(size) = groups
            .last_mut()
            .filter(|_| !disabled && previous_group == Some(migration))
        {
            *size += 1;
        } else {
            groups.push(1);
        }
        previous_group = (!disabled).then_some(migration);
        if disabled {
            continue;
        }
        driver.reset_debug_logs();
        if previous_enabled != Some(migration) {
            // Group options already include defaults when passed to the suite helper.
            let group_options = context.resolve_options(migration.as_ref());
            if let Err(error) = context
                .apply_options(driver, Some(&group_options), true)
                .await
            {
                report.failures.push(case_failure(suite, Some(name), error));
                continue;
            }
            previous_enabled = Some(migration);
        }
        test_count += 1;
        match driver.run_case(suite.name, name, &mut context).await {
            Ok(AdapterCaseOutcome::Skipped) => continue,
            Ok(AdapterCaseOutcome::Passed) => (),
            Err(error) => {
                driver.print_debug_logs();
                report.failures.push(case_failure(suite, Some(name), error));
            }
        }
        driver.cleanup_created_rows(context.options()).await;
        if index + 1 == cases.len() {
            let stats = AdapterSuiteStats {
                suite_name: suite.name.to_owned(),
                test_count,
                migration_count: context.migration_count,
                total_migration_time: context.total_migration_time,
                suite_duration: start.elapsed(),
                grouping: grouping_stats(&groups),
            };
            driver.suite_finished(&stats).await;
            report.suites.push(stats);
        }
    }
}

fn case_failure(
    suite: &AdapterSuite<'_>,
    name: Option<&str>,
    error: AuthError,
) -> AdapterCaseFailure {
    AdapterCaseFailure {
        suite_name: suite.name.to_owned(),
        case_name: name.map(str::to_owned),
        error,
    }
}

fn grouping_stats(groups: &[usize]) -> AdapterGroupingStats {
    let total_tests_in_groups = groups.iter().sum();
    let total_groups = groups.len();
    AdapterGroupingStats {
        total_groups,
        average_tests_per_group: total_tests_in_groups as f64 / total_groups as f64,
        largest_group_size: groups.iter().max().copied().unwrap_or_default(),
        smallest_group_size: groups.iter().min().copied().unwrap_or_default(),
        groups_with_multiple_tests: groups.iter().filter(|&&group| group > 1).count(),
        total_tests_in_groups,
    }
}

fn merge_options(target: &mut AdapterSuiteOptions, source: &AdapterSuiteOptions) {
    use indexmap::map::Entry;
    for (key, value) in source {
        if matches!(value, JsValue::Undefined) {
            continue;
        }
        match target.entry(key.clone()) {
            Entry::Occupied(mut entry) => match (entry.get_mut(), value) {
                (JsValue::Array(target), JsValue::Array(source)) => {
                    target.extend(source.iter().cloned())
                }
                (JsValue::Object(target), JsValue::Object(source)) => merge_options(target, source),
                (target, source) => *target = source.clone(),
            },
            Entry::Vacant(entry) => {
                _ = entry.insert(value.clone());
            }
        }
    }
}
