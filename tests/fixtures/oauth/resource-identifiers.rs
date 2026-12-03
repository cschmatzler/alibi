//! Application-owned asynchronous seed validation, shared by native and paired owners.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub(super) struct Identifiers {
    pub calls: AtomicUsize,
    pub fail_next: AtomicBool,
}

#[async_trait::async_trait]
impl alibi::plugins::OAuthResourceIdentifierValidator for Identifiers {
    async fn validate(&self, identifier: &str) -> alibi::AuthResult<bool> {
        _ = self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(alibi::AuthError::Forbidden(
                "Resource validation denied".into(),
            ));
        }
        Ok(identifier == "local-resource")
    }
}

#[derive(Debug)]
pub(super) struct FailingSeed(pub String);

#[async_trait::async_trait]
impl alibi::plugins::OAuthResourceIdentifierValidator for FailingSeed {
    async fn validate(&self, identifier: &str) -> alibi::AuthResult<bool> {
        if identifier == self.0 {
            return Err(alibi::AuthError::internal("Fixture seed failed"));
        }
        Ok(true)
    }
}

#[derive(Debug, Default)]
pub(super) struct SeedGate {
    calls: AtomicUsize,
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl alibi::plugins::OAuthResourceIdentifierValidator for SeedGate {
    async fn validate(&self, _: &str) -> alibi::AuthResult<bool> {
        match self.calls.fetch_add(1, Ordering::SeqCst) {
            0 => return Err(alibi::AuthError::internal("Fixture startup seed failed")),
            1 => {
                self.entered.notify_one();
                self.release.notified().await;
            }
            _ => {}
        }
        Ok(true)
    }
}
