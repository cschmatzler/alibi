use sea_orm::entity::prelude::*;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Serialize, DeriveEntityModel)]
#[sea_orm(table_name = "subscription")]
#[serde(rename_all = "camelCase")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub plan: String,
    #[sea_orm(column_name = "referenceId")]
    pub reference_id: String,
    #[sea_orm(column_name = "stripeCustomerId")]
    pub stripe_customer_id: Option<String>,
    #[sea_orm(column_name = "stripeSubscriptionId")]
    pub stripe_subscription_id: Option<String>,
    pub status: String,
    #[sea_orm(column_name = "periodStart")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub period_start: Option<DateTimeUtc>,
    #[sea_orm(column_name = "periodEnd")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub period_end: Option<DateTimeUtc>,
    #[sea_orm(column_name = "trialStart")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub trial_start: Option<DateTimeUtc>,
    #[sea_orm(column_name = "trialEnd")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub trial_end: Option<DateTimeUtc>,
    #[sea_orm(column_name = "cancelAtPeriodEnd")]
    pub cancel_at_period_end: Option<bool>,
    #[sea_orm(column_name = "cancelAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub cancel_at: Option<DateTimeUtc>,
    #[sea_orm(column_name = "canceledAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub canceled_at: Option<DateTimeUtc>,
    #[sea_orm(column_name = "endedAt")]
    #[serde(serialize_with = "alibi_core::store::serialize_stripe_date")]
    pub ended_at: Option<DateTimeUtc>,
    pub seats: Option<crate::Number>,
    #[sea_orm(column_name = "billingInterval")]
    pub billing_interval: Option<String>,
    #[sea_orm(column_name = "stripeScheduleId")]
    pub stripe_schedule_id: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
