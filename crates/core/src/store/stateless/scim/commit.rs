use super::{duplicate, storage::ScimData};
use crate::AuthResult;
use crate::store::scim::ScimConnectionBinding;
use indexmap::IndexMap;
use std::collections::HashSet;
use std::hash::Hash;

impl ScimData {
    pub(in crate::store::stateless) fn commit(
        &self,
        base: &Self,
        staged: &Self,
    ) -> AuthResult<Option<Self>> {
        if staged.generation == base.generation {
            return Ok(None);
        }
        if self.generation == base.generation {
            return Ok(Some(staged.clone()));
        }

        let conflict = || self.concurrent_change(base, staged);
        let mut group_changes = staged.groups.clone();
        let delta = self.generation.wrapping_sub(base.generation);
        for group in group_changes.values_mut() {
            for member in group.members.values_mut() {
                if let Some(position) = member.insertion_order.as_mut()
                    && *position >= base.generation
                {
                    *position = position.wrapping_add(delta);
                }
            }
        }
        let merged = Self {
            generation: staged.generation.wrapping_add(delta),
            bindings: self.merge_bindings(base, staged)?.ok_or_else(conflict)?,
            users: merge(&self.users, &base.users, &staged.users).ok_or_else(conflict)?,
            groups: merge(&self.groups, &base.groups, &group_changes).ok_or_else(conflict)?,
            subjects: merge(&self.subjects, &base.subjects, &staged.subjects)
                .ok_or_else(conflict)?,
            tombstones: merge(&self.tombstones, &base.tombstones, &staged.tombstones)
                .ok_or_else(conflict)?,
            grants: merge(&self.grants, &base.grants, &staged.grants).ok_or_else(conflict)?,
        };
        merged.check_unique_rows()?;
        Ok(Some(merged))
    }

    fn merge_bindings(
        &self,
        base: &Self,
        staged: &Self,
    ) -> AuthResult<Option<IndexMap<String, ScimConnectionBinding>>> {
        let mut expected = base.bindings.clone();
        let mut wanted = staged.bindings.clone();
        for (key, changed) in &mut wanted {
            let (Some(before), Some(live)) = (base.bindings.get(key), self.bindings.get(key))
            else {
                continue;
            };
            if before.decommission_status != "active"
                || !is_active_fence(before, changed)
                || !is_active_fence(before, live)
            {
                continue;
            }
            // Both writes fenced an active connection. Rebase the increment
            // while keeping the ordinary conflict check for any retirement.
            let increment = changed.decommission_revision - before.decommission_revision;
            changed.decommission_revision = live
                .decommission_revision
                .checked_add(increment)
                .ok_or_else(|| crate::AuthError::internal("SCIM connection revision overflow"))?;
            _ = expected.insert(key.clone(), live.clone());
        }
        Ok(merge(&self.bindings, &expected, &wanted))
    }

    fn check_unique_rows(&self) -> AuthResult<()> {
        for (unique, model) in [
            (
                unique(self.bindings.values().map(|row| row.id.as_str())),
                "scimConnectionBinding",
            ),
            (
                unique(self.subjects.values().map(|row| row.id.as_str())),
                "scimSubject",
            ),
            (
                unique(self.tombstones.values().map(|row| row.id.as_str())),
                "scimIdentityTombstone",
            ),
            (
                unique(self.grants.values().map(|row| row.grant_key.as_str())),
                "scimProjectionGrant",
            ),
            (
                unique(self.users.values().map(|row| row.order_key.as_str())),
                "scimUser",
            ),
            (
                unique(
                    self.users
                        .values()
                        .map(|row| row.connection_user_key.as_str()),
                ),
                "scimUser",
            ),
            (
                unique(
                    self.users
                        .values()
                        .map(|row| row.attributes.user_name_key.as_str()),
                ),
                "scimUser",
            ),
            (
                unique(
                    self.users
                        .values()
                        .filter_map(|row| row.attributes.external_id_key.as_deref()),
                ),
                "scimUser",
            ),
            (
                unique(self.groups.values().map(|row| row.order_key.as_str())),
                "scimGroup",
            ),
            (
                unique(
                    self.groups
                        .values()
                        .map(|row| row.display_name_key.as_str()),
                ),
                "scimGroup",
            ),
            (
                unique(
                    self.groups
                        .values()
                        .filter_map(|row| row.external_id_key.as_deref()),
                ),
                "scimGroup",
            ),
            (
                unique(
                    self.groups
                        .values()
                        .flat_map(|group| group.members.values().map(|row| row.id.as_str())),
                ),
                "scimGroupMember",
            ),
        ] {
            if !unique {
                return Err(duplicate(model));
            }
        }
        Ok(())
    }
}

fn is_active_fence(before: &ScimConnectionBinding, after: &ScimConnectionBinding) -> bool {
    let mut expected = before.clone();
    expected.decommission_revision = after.decommission_revision;
    after.decommission_revision > before.decommission_revision && expected == *after
}

fn unique<'a>(mut values: impl Iterator<Item = &'a str>) -> bool {
    let mut keys = HashSet::new();
    values.all(|value| keys.insert(value))
}

/// Apply only this transaction's rows. A concurrent change to an observed
/// fence, subject, or resource invalidates the plan before any row is published.
fn merge<K, V>(
    live: &IndexMap<K, V>,
    base: &IndexMap<K, V>,
    staged: &IndexMap<K, V>,
) -> Option<IndexMap<K, V>>
where
    K: Clone + Eq + Hash,
    V: Clone + PartialEq,
{
    let mut next = live.clone();
    for (key, old) in base {
        let changed = staged.get(key);
        if changed == Some(old) {
            continue;
        }
        if live.get(key) != Some(old) {
            return None;
        }
        if let Some(value) = changed {
            _ = next.insert(key.clone(), value.clone());
        } else {
            _ = next.shift_remove(key);
        }
    }
    for (key, value) in staged {
        if base.contains_key(key) {
            continue;
        }
        if live.contains_key(key) {
            return None;
        }
        _ = next.insert(key.clone(), value.clone());
    }
    Some(next)
}
