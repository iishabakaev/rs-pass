use rs_pass_generator::strength;
use rs_pass_model::{Item, ItemKind};
use secrecy::SecretString;

use crate::{WeakPassword, passwords};

/// zxcvbn with the item's title, username and URLs as user inputs (penalises reuse of them).
pub(crate) fn find(items: &[Item], below: u8) -> Vec<WeakPassword> {
    passwords(items)
        .filter_map(|(item, password)| {
            let mut inputs: Vec<&str> = vec![item.title.as_str()];
            if let ItemKind::Login(login) = &item.kind {
                inputs.extend(login.username.as_deref());
                inputs.extend(login.urls.iter().map(|u| u.url.as_str()));
            }
            let score = strength(&SecretString::from(password.expose()), &inputs).score;
            (score < below).then_some(WeakPassword {
                item: item.id,
                score,
            })
        })
        .collect()
}
