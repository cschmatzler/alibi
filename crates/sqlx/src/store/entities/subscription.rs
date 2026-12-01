use crate::SqlxModel;
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow, SqlxModel)]
#[auth(table = "subscription")]
#[serde(rename_all = "camelCase")]
pub struct Model {
    pub id: String,
    pub plan: String,
    #[sqlx(rename = "referenceId")]
    pub reference_id: String,
    #[sqlx(rename = "stripeCustomerId")]
    pub stripe_customer_id: Option<String>,
    #[sqlx(rename = "stripeSubscriptionId")]
    pub stripe_subscription_id: Option<String>,
    pub status: String,
    #[sqlx(rename = "periodStart")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub period_start: Option<DateTime<Utc>>,
    #[sqlx(rename = "periodEnd")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub period_end: Option<DateTime<Utc>>,
    #[sqlx(rename = "trialStart")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub trial_start: Option<DateTime<Utc>>,
    #[sqlx(rename = "trialEnd")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub trial_end: Option<DateTime<Utc>>,
    #[sqlx(rename = "cancelAtPeriodEnd")]
    pub cancel_at_period_end: Option<bool>,
    #[sqlx(rename = "cancelAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub cancel_at: Option<DateTime<Utc>>,
    #[sqlx(rename = "canceledAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub canceled_at: Option<DateTime<Utc>>,
    #[sqlx(rename = "endedAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub ended_at: Option<DateTime<Utc>>,
    pub seats: Option<crate::Number>,
    #[sqlx(rename = "billingInterval")]
    pub billing_interval: Option<String>,
    #[sqlx(rename = "stripeScheduleId")]
    pub stripe_schedule_id: Option<String>,
}
