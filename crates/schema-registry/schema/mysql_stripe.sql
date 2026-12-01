-- Generated from Better Auth 1.7.29 with Stripe subscriptions enabled.

create table `subscription` (`id` varchar(36) not null primary key, `plan` text not null, `referenceId` text not null, `stripeCustomerId` text, `stripeSubscriptionId` text, `status` text not null, `periodStart` timestamp(3), `periodEnd` timestamp(3), `trialStart` timestamp(3), `trialEnd` timestamp(3), `cancelAtPeriodEnd` boolean, `cancelAt` timestamp(3), `canceledAt` timestamp(3), `endedAt` timestamp(3), `seats` integer, `billingInterval` text, `stripeScheduleId` text);
