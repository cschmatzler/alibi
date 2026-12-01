use super::{AdapterCaseOutcome, AdapterFixtureModel, AdapterFixtureRow, AdapterSuite};
use alibi_core::store::memory::{
    MemoryAdapter, MemoryMatchMode, MemoryOperator, MemoryPredicate, MemoryQuery,
};
use alibi_core::utils::json::{JsObject, JsValue};
use alibi_core::{AuthError, AuthResult};

#[derive(Clone, Copy)]
enum Expected {
    FindOne(bool),
    FindManyOne,
    FindManyMatch,
    FindManyExclude(usize),
    Count,
    Update,
    Delete,
}

#[derive(Clone, Copy)]
enum FilterValue {
    Text(&'static str),
    OneOf(&'static [&'static str]),
}

struct Case {
    name: &'static str,
    email: &'static str,
    user_name: &'static str,
    operator: MemoryOperator,
    filter: FilterValue,
    expected: Expected,
}

impl Case {
    fn predicate(&self) -> MemoryPredicate {
        let value = match self.filter {
            FilterValue::Text(value) => JsValue::String(value.into()),
            FilterValue::OneOf(values) => JsValue::Array(
                values
                    .iter()
                    .map(|value| JsValue::String((*value).into()))
                    .collect(),
            ),
        };
        let mode = if matches!(self.expected, Expected::FindOne(false)) {
            MemoryMatchMode::Sensitive
        } else {
            MemoryMatchMode::Insensitive
        };
        MemoryPredicate {
            operator: self.operator,
            mode,
            ..MemoryPredicate::equal("email", value)
        }
    }
}

const CASES: &[Case] = &[
    Case {
        name: "findOne - eq with mode insensitive should match regardless of case",
        email: "TestUser@Example.COM",
        user_name: "CaseTest",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("testuser@example.com"),
        expected: Expected::FindOne(true),
    },
    Case {
        name: "findOne - eq with mode sensitive (default) should not match different case",
        email: "ExactCase@Test.com",
        user_name: "ExactCase",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("exactcase@test.com"),
        expected: Expected::FindOne(false),
    },
    Case {
        name: "findMany - eq with mode insensitive",
        email: "FindMany@EQ.Test",
        user_name: "FindManyEQ",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("findmany@eq.test"),
        expected: Expected::FindManyOne,
    },
    Case {
        name: "findMany - ne with mode insensitive",
        email: "ExcludeMe@NE.Test",
        user_name: "ExcludeMe",
        operator: MemoryOperator::NotEqual,
        filter: FilterValue::Text("excludeme@ne.test"),
        expected: Expected::FindManyExclude(3),
    },
    Case {
        name: "findMany - in with mode insensitive",
        email: "InArray@Test.COM",
        user_name: "InArray",
        operator: MemoryOperator::In,
        filter: FilterValue::OneOf(&["other@test.com", "inarray@test.com", "third@test.com"]),
        expected: Expected::FindManyOne,
    },
    Case {
        name: "findMany - not_in with mode insensitive",
        email: "NotIn@Exclude.Test",
        user_name: "NotIn",
        operator: MemoryOperator::NotIn,
        filter: FilterValue::OneOf(&["notin@exclude.test"]),
        expected: Expected::FindManyExclude(2),
    },
    Case {
        name: "findMany - contains with mode insensitive",
        email: "prefixCONTAINSsuffix@test.com",
        user_name: "Contains",
        operator: MemoryOperator::Contains,
        filter: FilterValue::Text("containssuffix"),
        expected: Expected::FindManyMatch,
    },
    Case {
        name: "findMany - starts_with with mode insensitive",
        email: "STARTSwith@test.com",
        user_name: "StartsWith",
        operator: MemoryOperator::StartsWith,
        filter: FilterValue::Text("starts"),
        expected: Expected::FindManyMatch,
    },
    Case {
        name: "findMany - ends_with with mode insensitive",
        email: "user@ENDSWITH.Com",
        user_name: "EndsWith",
        operator: MemoryOperator::EndsWith,
        filter: FilterValue::Text("endswith.com"),
        expected: Expected::FindManyMatch,
    },
    Case {
        name: "count - with mode insensitive",
        email: "CountTest@Case.INSENSITIVE",
        user_name: "CountTest",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("counttest@case.insensitive"),
        expected: Expected::Count,
    },
    Case {
        name: "update - where with mode insensitive",
        email: "UpdateWhere@Insensitive.Test",
        user_name: "BeforeUpdate",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("updatewhere@insensitive.test"),
        expected: Expected::Update,
    },
    Case {
        name: "deleteMany - where with mode insensitive",
        email: "DeleteMany@Case.INSENSITIVE",
        user_name: "ToDelete",
        operator: MemoryOperator::Equal,
        filter: FilterValue::Text("deletemany@case.insensitive"),
        expected: Expected::Delete,
    },
];

/// The published case-insensitive adapter suite, configured for a memory adapter.
#[must_use]
pub fn memory_case_insensitive_suite() -> AdapterSuite<'static> {
    AdapterSuite {
        name: "case-insensitive",
        cases: CASES.iter().map(|case| (case.name, None)).collect(),
        ..AdapterSuite::default()
    }
}

/// Run one case against a dedicated memory adapter using the caller's fixture factory.
pub fn verify_memory_case_insensitive(
    adapter: &MemoryAdapter,
    name: &str,
    mut generate: impl FnMut(AdapterFixtureModel) -> AdapterFixtureRow,
) -> AuthResult<AdapterCaseOutcome> {
    let case = CASES.iter().find(|case| case.name == name).ok_or_else(|| {
        AuthError::internal(format!("Unknown case-insensitive adapter case {name}"))
    })?;
    let companions = match case.expected {
        Expected::FindManyExclude(count) => count,
        Expected::Delete => 1,
        _ => 0,
    };
    let other_ids = (0..companions)
        .map(|_| create_user(adapter, generate(AdapterFixtureModel::User)))
        .collect::<AuthResult<Vec<_>>>()?;
    let mut row = generate(AdapterFixtureModel::User);
    _ = row.insert("email".into(), case.email.into());
    _ = row.insert("name".into(), case.user_name.into());
    let id = create_user(adapter, row)?;
    let predicate = [case.predicate()];
    let matched = match case.expected {
        Expected::FindOne(matches) => {
            let row = adapter.find_one("user", &predicate, None, &[])?;
            if matches {
                row.is_some_and(|row| {
                    row.get("id") == Some(&id)
                        && row.get("email").and_then(JsValue::as_str) == Some(case.email)
                })
            } else {
                row.is_none()
            }
        }
        Expected::FindManyOne => {
            let rows = find_users(adapter, &predicate)?;
            matches!(rows.as_slice(), [row] if row.get("id") == Some(&id))
        }
        Expected::FindManyMatch => find_users(adapter, &predicate)?
            .iter()
            .any(|row| row.get("id") == Some(&id)),
        Expected::FindManyExclude(_) => {
            let rows = find_users(adapter, &predicate)?;
            rows.iter().all(|row| row.get("id") != Some(&id))
                && rows.iter().any(|row| row.get("id") == other_ids.first())
        }
        Expected::Count => adapter.count("user", &predicate)? > 0,
        Expected::Update => {
            let update = [("name".into(), JsValue::String("AfterUpdate".into()))]
                .into_iter()
                .collect();
            adapter
                .update("user", &predicate, &update)?
                .is_some_and(|row| {
                    row.get("id") == Some(&id)
                        && row.get("name").and_then(JsValue::as_str) == Some("AfterUpdate")
                })
        }
        Expected::Delete => {
            _ = adapter.delete_many("user", &predicate)?;
            let deleted = adapter
                .find_one("user", &[MemoryPredicate::equal("id", id)], None, &[])?
                .is_none();
            let other = other_ids
                .into_iter()
                .next()
                .ok_or_else(|| AuthError::internal("Missing companion user"))?;
            deleted
                && adapter
                    .find_one("user", &[MemoryPredicate::equal("id", other)], None, &[])?
                    .is_some()
        }
    };
    if !matched {
        return Err(AuthError::internal(format!("Unexpected result for {name}")));
    }
    Ok(AdapterCaseOutcome::Passed)
}

fn find_users(adapter: &MemoryAdapter, filter: &[MemoryPredicate]) -> AuthResult<Vec<JsObject>> {
    adapter.find_many(
        "user",
        MemoryQuery {
            filter,
            ..MemoryQuery::default()
        },
    )
}

fn create_user(adapter: &MemoryAdapter, row: AdapterFixtureRow) -> AuthResult<JsValue> {
    let row = row
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    adapter
        .create("user", row)?
        .get("id")
        .cloned()
        .ok_or_else(|| AuthError::internal("Missing created user ID"))
}
