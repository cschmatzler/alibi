-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

alter table "user" add "stripeCustomerId" varchar(8000);

create table "subscription" ("id" integer identity not null primary key, "plan" varchar(8000) not null, "referenceId" varchar(8000) not null, "stripeCustomerId" varchar(8000), "stripeSubscriptionId" varchar(8000), "status" varchar(8000) not null, "periodStart" datetime2(3), "periodEnd" datetime2(3), "trialStart" datetime2(3), "trialEnd" datetime2(3), "cancelAtPeriodEnd" smallint, "cancelAt" datetime2(3), "canceledAt" datetime2(3), "endedAt" datetime2(3), "seats" integer, "billingInterval" varchar(8000), "stripeScheduleId" varchar(8000));
