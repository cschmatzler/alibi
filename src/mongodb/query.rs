use super::{
    MongoResult,
    model::{MongoIdType, MongoModel},
};
use ::mongodb::bson::{Bson, Document, doc};
pub use alibi_core::store::memory::{
    MemoryConnector as MongoConnector, MemoryMatchMode as MongoMatchMode,
    MemoryOperator as MongoOperator,
};

/// One comparison over a logical model field.
#[derive(Clone, Debug)]
pub struct MongoPredicate {
    pub field: String,
    pub value: Bson,
    pub operator: MongoOperator,
    pub connector: MongoConnector,
    pub mode: MongoMatchMode,
}

impl MongoPredicate {
    #[must_use]
    pub fn equal(field: impl Into<String>, value: impl Into<Bson>) -> Self {
        Self {
            field: field.into(),
            value: value.into(),
            operator: MongoOperator::Equal,
            connector: MongoConnector::And,
            mode: MongoMatchMode::Sensitive,
        }
    }

    fn condition(&self, model: &MongoModel, id_type: MongoIdType) -> MongoResult<Document> {
        use MongoOperator::{
            Contains, EndsWith, Equal, GreaterThan, GreaterThanOrEqual, In, LessThan,
            LessThanOrEqual, NotEqual, NotIn, StartsWith,
        };
        let field = model.field_name(&self.field);
        let is_id = model.is_id(&self.field);
        let insensitive = !is_id
            && self.mode == MongoMatchMode::Insensitive
            && (self.value.as_str().is_some()
                || matches!(&self.value, Bson::Array(values) if values.iter().all(|value| value.as_str().is_some())));
        if insensitive {
            if let Some(value) = self.value.as_str()
                && matches!(self.operator, Equal | NotEqual)
            {
                let expression = regex(format!("^{}$", escape_regex(value)), true);
                return Ok(if self.operator == NotEqual {
                    doc! { field: { "$not": expression } }
                } else {
                    doc! { field: expression }
                });
            }
            if let Bson::Array(values) = &self.value
                && values.iter().all(|value| value.as_str().is_some())
                && matches!(self.operator, In | NotIn)
            {
                if values.is_empty() {
                    return Ok(if self.operator == In {
                        doc! { "$expr": { "$eq": [1, 0] } }
                    } else {
                        Document::new()
                    });
                }
                let conditions: Vec<_> = values
                    .iter()
                    .filter_map(Bson::as_str)
                    .map(|value| doc! { field: regex(format!("^{}$", escape_regex(value)), true) })
                    .collect();
                let operator = if self.operator == In { "$or" } else { "$nor" };
                return Ok(doc! { operator: conditions });
            }
        }

        let operator = match self.operator {
            Equal => None,
            NotEqual => Some("$ne"),
            In => Some("$in"),
            NotIn => Some("$nin"),
            GreaterThan => Some("$gt"),
            GreaterThanOrEqual => Some("$gte"),
            LessThan => Some("$lt"),
            LessThanOrEqual => Some("$lte"),
            Contains | StartsWith | EndsWith => {
                let escaped = escape_regex(self.value.as_str().unwrap_or_default());
                let pattern = match self.operator {
                    StartsWith => format!("^{escaped}"),
                    EndsWith => format!("{escaped}$"),
                    _ => format!(".*{escaped}.*"),
                };
                return Ok(doc! { field: regex(pattern, insensitive) });
            }
        };
        let value = if is_id {
            id_type.query_value(self.value.clone())?
        } else {
            self.value.clone()
        };
        let value = if matches!(self.operator, In | NotIn) && !matches!(value, Bson::Array(_)) {
            Bson::Array(vec![value])
        } else {
            value
        };
        Ok(match operator {
            Some(operator) => doc! { field: { operator: value } },
            None => doc! { field: value },
        })
    }
}

pub(super) fn filter(
    model: &MongoModel,
    id_type: MongoIdType,
    predicates: &[MongoPredicate],
) -> MongoResult<Document> {
    match predicates {
        [] => Ok(Document::new()),
        [predicate] => predicate.condition(model, id_type),
        many => {
            let mut and = Vec::new();
            let mut or = Vec::new();
            for predicate in many {
                let condition = predicate.condition(model, id_type)?;
                match predicate.connector {
                    MongoConnector::And => and.push(condition),
                    MongoConnector::Or => or.push(condition),
                }
            }
            let mut clause = Document::new();
            if !and.is_empty() {
                _ = clause.insert("$and", and);
            }
            if !or.is_empty() {
                _ = clause.insert("$or", or);
            }
            Ok(clause)
        }
    }
}

fn regex(pattern: String, insensitive: bool) -> Document {
    let mut document = doc! { "$regex": pattern };
    if insensitive {
        _ = document.insert("$options", "i");
    }
    document
}

fn escape_regex(value: &str) -> String {
    let mut escaped = String::new();
    for character in char::decode_utf16(value.encode_utf16().take(256))
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
    {
        if ".*+?^${}()|[]\\".contains(character) {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Ordering by a logical model field.
#[derive(Clone, Copy, Debug)]
pub struct MongoSort<'a> {
    pub field: &'a str,
    pub descending: bool,
}

/// A relation to another model registered on the same adapter.
#[derive(Clone, Copy, Debug)]
pub struct MongoJoin<'a> {
    pub model: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub one: bool,
    pub limit: Option<f64>,
}

/// Query, projection, pagination, and optional joins for model reads.
#[derive(Clone, Copy, Debug, Default)]
pub struct MongoQuery<'a> {
    pub filter: &'a [MongoPredicate],
    pub select: Option<&'a [&'a str]>,
    pub sort: Option<MongoSort<'a>>,
    pub offset: Option<f64>,
    pub limit: Option<f64>,
    pub joins: &'a [MongoJoin<'a>],
}
