//! Rolling-window quota arithmetic shared by the database-backed rate limiters.
//!
//! A bucket stores a request `count` and the `last_request` time in Unix
//! milliseconds. Storage adapters read a
//! bucket, call [`step`], and write the result back under a compare-and-swap
//! predicate on the observed `count` and `last_request`.

use super::{EndpointRateLimit, RateLimitDecision};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Retains the longest configured window for a shared database quota store.
#[derive(Clone, Debug)]
pub struct PruningWindow(Arc<AtomicU64>);

impl Default for PruningWindow {
    fn default() -> Self {
        Self(Arc::new(AtomicU64::new(
            super::AUTH_LIMIT
                .window_seconds
                .max(super::EMAIL_LIMIT.window_seconds)
                .to_bits(),
        )))
    }
}

impl PruningWindow {
    pub fn observe(&self, seconds: f64) {
        if seconds.is_finite() && seconds > 0.0 {
            // Positive finite floats have the same ordering as their bit patterns.
            _ = self.0.fetch_max(seconds.to_bits(), Ordering::Relaxed);
        }
    }

    /// Strict upper bound for expired integer-millisecond timestamps.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Round milliseconds up for a strict integer comparison and saturate outside the storage range"
    )]
    pub fn cutoff(&self, now: i64, current_window: f64) -> Option<i64> {
        let configured = f64::from_bits(self.0.load(Ordering::Relaxed));
        let window = configured.max(current_window);
        let cutoff = crate::utils::javascript::number_from_i64(now) - window * 1000.0;
        cutoff.is_finite().then(|| cutoff.ceil() as i64)
    }
}

/// The outcome of one request against an observed bucket.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    /// Over quota inside the window.
    Blocked { retry_after: f64 },
    /// Admitted; store `count`. `reset` means the window had elapsed.
    Allowed { count: f64, reset: bool },
}

impl From<Step> for Option<RateLimitDecision> {
    fn from(step: Step) -> Self {
        match step {
            Step::Blocked { retry_after } => Some(RateLimitDecision::Blocked { retry_after }),
            Step::Allowed { .. } => None,
        }
    }
}

/// Decide one request given the stored `count` and `last_request`.
#[must_use]
pub fn step(count: f64, last_request: i64, now: i64, rule: &EndpointRateLimit) -> Step {
    let elapsed = (crate::utils::javascript::number_from_i64(now)
        - crate::utils::javascript::number_from_i64(last_request))
        / 1000.0;
    let expired = elapsed >= rule.window_seconds;
    if !expired
        && (rule.window_seconds.is_nan()
            || rule.max_requests.is_nan()
            || count >= rule.max_requests)
    {
        return Step::Blocked {
            retry_after: (rule.window_seconds - elapsed).ceil(),
        };
    }
    Step::Allowed {
        count: if expired { 1.0 } else { count + 1.0 },
        reset: expired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn future_last_request_extends_retry_after() {
        let rule = EndpointRateLimit {
            window_seconds: 10.0,
            max_requests: 3.0,
        };
        assert_eq!(
            step(3.0, 3000, 1000, &rule),
            Step::Blocked { retry_after: 12.0 }
        );
        assert_eq!(
            step(2.0, 3000, 1000, &rule),
            Step::Allowed {
                count: 3.0,
                reset: false
            }
        );
        assert_eq!(
            step(3.0, 3000, 13000, &rule),
            Step::Allowed {
                count: 1.0,
                reset: true
            }
        );
    }
}
