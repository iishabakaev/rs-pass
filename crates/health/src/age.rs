use rs_pass_model::{Item, ItemKind, Timestamp};

use crate::{OldPassword, Options, passwords};

const DAY_MS: i64 = 86_400_000;

/// Current password set at the latest history replacement, else at item creation.
pub(crate) fn set_at(item: &Item) -> Timestamp {
    match &item.kind {
        ItemKind::Login(login) => login
            .password_history
            .iter()
            .map(|h| h.replaced)
            .max()
            .unwrap_or(item.created),
        _ => item.created,
    }
}

pub(crate) fn find(items: &[Item], options: &Options) -> Vec<OldPassword> {
    passwords(items)
        .filter_map(|(item, _)| {
            let days = options.now.0.saturating_sub(set_at(item).0) / DAY_MS;
            let age_days = u32::try_from(days).ok()?;
            (age_days > options.old_after_days).then_some(OldPassword {
                item: item.id,
                age_days,
            })
        })
        .collect()
}
