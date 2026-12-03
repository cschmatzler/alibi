//! Shared utility modules for `alibi-core`.

pub mod concurrent;
pub mod cookie_utils;
pub mod datetime;
pub mod email;
pub mod fetch_metadata;
pub mod host;
pub mod id;
pub mod ip;
pub mod javascript;
pub mod json;
pub mod jwe;
pub mod oauth_basic;
pub mod password;
pub mod redirect_uri;
pub mod sessions;
pub mod string;
pub mod username;
pub mod url;
pub mod wildcard;

use std::sync::{Mutex, MutexGuard};

/// Normalize a user identity email to the canonical persisted form.
pub fn normalize_user_email(email: &str) -> String {
    email.to_lowercase()
}

/// Normalize a pathname for configured auth path lists and quota keys.
#[must_use]
pub fn normalize_auth_path<'a>(path: &'a str, base_path: &str) -> &'a str {
    let path = path.trim_end_matches('/');
    let base_path = base_path.trim_end_matches('/');
    if path == base_path || path.is_empty() {
        return "/";
    }
    path.strip_prefix(base_path)
        .filter(|suffix| suffix.starts_with('/'))
        .unwrap_or(path)
}

/// Lock a mutex whose critical sections cannot leave the guarded data inconsistent.
pub(crate) trait LockUnpoisoned<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;
}

impl<T> LockUnpoisoned<T> for Mutex<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
