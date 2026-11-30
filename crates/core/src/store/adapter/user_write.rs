use super::{callback_error, cancelled_by_hook};
use crate::store::{DatabaseHookContext, DatabaseHooks, HookBackend, PreparedUserUpdate};
use crate::{AuthError, AuthResult, AuthSchema};
use std::sync::Arc;

pub async fn prepare_update<S: AuthSchema, B: HookBackend>(
    hooks: &[Arc<dyn DatabaseHooks<S, B>>],
    context: &DatabaseHookContext<'_, B>,
    id: &str,
    update: &mut PreparedUserUpdate,
) -> AuthResult<()> {
    for hook in hooks {
        if hook
            .before_update_user(id, &mut update.data, context)
            .await
            .map_err(callback_error)?
            .is_cancelled()
        {
            return Err(cancelled_by_hook("user update"));
        }
    }
    update.apply_adapter_transforms().await
}

pub async fn after_update<S: AuthSchema, B: HookBackend>(
    hooks: &[Arc<dyn DatabaseHooks<S, B>>],
    context: &DatabaseHookContext<'_, B>,
    user: &S::User,
) -> AuthResult<()> {
    for hook in hooks {
        hook.after_update_user(user, context)
            .await
            .map_err(callback_error)?;
    }
    Ok(())
}

pub async fn before_delete<S: AuthSchema, B: HookBackend>(
    hooks: &[Arc<dyn DatabaseHooks<S, B>>],
    context: &DatabaseHookContext<'_, B>,
    user: &S::User,
) -> AuthResult<bool> {
    for hook in hooks {
        if hook.before_delete_user(user, context).await?.is_cancelled() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[must_use]
pub fn failed_to_delete_user() -> AuthError {
    AuthError::Upstream {
        status: 400,
        code: crate::error::codes::FAILED_TO_DELETE_USER,
        message: "Failed to delete user",
    }
}
