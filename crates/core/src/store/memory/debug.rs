use super::{MemoryConnector, MemoryJoin, MemoryJoinRelation, MemoryMatchMode, MemoryPredicate};
use crate::utils::json::{JsObject, JsString, JsValue};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

/// A memory adapter operation that can emit diagnostic entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryOperation {
    Create,
    Update,
    UpdateMany,
    FindOne,
    FindMany,
    Delete,
    DeleteMany,
    ConsumeOne,
    IncrementOne,
    Count,
}

impl MemoryOperation {
    /// Operation name in the adapter's diagnostic output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::UpdateMany => "updateMany",
            Self::FindOne => "findOne",
            Self::FindMany => "findMany",
            Self::Delete => "delete",
            Self::DeleteMany => "deleteMany",
            Self::ConsumeOne => "consumeOne",
            Self::IncrementOne => "incrementOne",
            Self::Count => "count",
        }
    }

    const fn steps(self) -> u8 {
        match self {
            Self::Create | Self::Update | Self::UpdateMany => 4,
            Self::FindOne | Self::FindMany | Self::ConsumeOne | Self::IncrementOne => 3,
            Self::Delete | Self::DeleteMany | Self::Count => 2,
        }
    }
}

/// Opt-in adapter diagnostics. Capture mode retains entries on the adapter instance.
#[derive(Clone, Default)]
pub enum MemoryDebugLogs {
    #[default]
    Disabled,
    All,
    Selected {
        operations: Vec<MemoryOperation>,
        condition: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    },
    Capture,
}

#[derive(Clone, Debug)]
pub struct MemoryDebugEntry {
    pub operation: MemoryOperation,
    pub sequence: u64,
    pub step: u8,
    pub steps: u8,
    pub action: &'static str,
    pub fields: JsObject,
}

pub(super) struct DebugState {
    mode: MemoryDebugLogs,
    entries: Mutex<Vec<MemoryDebugEntry>>,
}

impl DebugState {
    pub(super) fn new(mode: MemoryDebugLogs) -> Option<Arc<Self>> {
        (!matches!(mode, MemoryDebugLogs::Disabled)).then(|| {
            Arc::new(Self {
                mode,
                entries: Mutex::default(),
            })
        })
    }

    pub(super) fn take(&self) -> Vec<MemoryDebugEntry> {
        std::mem::take(
            &mut *self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub(super) fn fork(&self) -> Option<Arc<Self>> {
        Self::new(self.mode.clone())
    }
}

pub(super) struct DebugCall<'a> {
    state: Option<&'a DebugState>,
    operation: MemoryOperation,
    sequence: u64,
    model: &'a str,
}

impl<'a> DebugCall<'a> {
    pub(super) fn new(
        state: Option<&'a DebugState>,
        operation: MemoryOperation,
        model: &'a str,
    ) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            state,
            operation,
            sequence: state.map_or(0, |_| NEXT.fetch_add(1, Ordering::Relaxed)),
            model,
        }
    }

    pub(super) fn emit<const N: usize>(
        &self,
        step: u8,
        action: &'static str,
        fields: impl FnOnce() -> [(&'static str, JsValue); N],
    ) {
        let Some(state) = self.state else { return };
        if let MemoryDebugLogs::Selected {
            operations,
            condition,
        } = &state.mode
            && (!condition.as_ref().is_none_or(|condition| condition())
                || !operations.contains(&self.operation))
        {
            return;
        }
        let mut payload: JsObject = [(JsString::from("model"), JsValue::String(self.model.into()))]
            .into_iter()
            .collect();
        payload.extend(fields().into_iter().map(|(key, value)| (key.into(), value)));
        let steps = self.operation.steps();
        if matches!(state.mode, MemoryDebugLogs::Capture) {
            state
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(MemoryDebugEntry {
                    operation: self.operation,
                    sequence: self.sequence,
                    step,
                    steps,
                    action,
                    fields: payload,
                });
        } else {
            tracing::info!(
                adapter = "Memory Adapter",
                operation = self.operation.name(),
                sequence = self.sequence,
                step,
                steps,
                action,
                fields = ?payload,
                "Memory adapter operation"
            );
        }
    }

    pub(super) fn data(&self, step: u8, action: &'static str, value: impl FnOnce() -> JsValue) {
        self.emit(step, action, || [("data", value())]);
    }
}

pub(super) fn predicates(filter: &[MemoryPredicate]) -> JsValue {
    JsValue::Array(
        filter
            .iter()
            .map(|predicate| {
                JsValue::Object(
                    [
                        (
                            "operator".into(),
                            JsValue::String(predicate.operator.native().into()),
                        ),
                        (
                            "connector".into(),
                            match predicate.connector {
                                MemoryConnector::And => JsValue::String("AND".into()),
                                MemoryConnector::Or => JsValue::String("OR".into()),
                            },
                        ),
                        ("field".into(), JsValue::String(predicate.field.clone())),
                        ("value".into(), predicate.value.clone()),
                        (
                            "mode".into(),
                            match predicate.mode {
                                MemoryMatchMode::Sensitive => JsValue::String("sensitive".into()),
                                MemoryMatchMode::Insensitive => {
                                    JsValue::String("insensitive".into())
                                }
                            },
                        ),
                    ]
                    .into_iter()
                    .collect(),
                )
            })
            .collect(),
    )
}

pub(super) fn joins(joins: &[MemoryJoin<'_>], default_limit: f64) -> JsValue {
    if joins.is_empty() {
        return JsValue::Undefined;
    }
    JsValue::Object(
        joins
            .iter()
            .map(|join| {
                let (relation, limit) = match join.relation {
                    MemoryJoinRelation::One => ("one-to-one", 1.0),
                    MemoryJoinRelation::Many { limit } => {
                        ("one-to-many", limit.unwrap_or(default_limit))
                    }
                };
                let on = [
                    ("from".into(), JsValue::String(join.from.clone())),
                    ("to".into(), JsValue::String(join.to.clone())),
                ];
                (
                    join.model.into(),
                    JsValue::Object(
                        [
                            ("modelKey".into(), JsValue::String(join.output.into())),
                            ("on".into(), JsValue::Object(on.into_iter().collect())),
                            ("limit".into(), JsValue::Number(limit)),
                            ("relation".into(), JsValue::String(relation.into())),
                        ]
                        .into_iter()
                        .collect(),
                    ),
                )
            })
            .collect(),
    )
}

pub(super) fn row(row: Option<&JsObject>) -> JsValue {
    row.map_or(JsValue::Null, |row| JsValue::Object(row.clone()))
}
