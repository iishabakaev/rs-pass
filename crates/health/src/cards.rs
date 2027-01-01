//! Cards past or near their expiry (`MM/YYYY`, also `MM/YY` and `YYYY-MM`).

use rs_pass_model::{Item, ItemId, ItemKind, Timestamp};

use crate::Options;

/// `(year, month)` of an expiry string.
pub(crate) fn parse_expiry(raw: &str) -> Option<(i32, u8)> {
    let (a, b) = raw.trim().split_once(['/', '-'])?;
    let (a, b) = (a.trim(), b.trim());
    let (month, year) = if a.len() == 4 { (b, a) } else { (a, b) };
    let month: u8 = month.parse().ok()?;
    let year: i32 = year.parse().ok()?;
    let year = if year < 100 { 2000 + year } else { year };
    (1..=12).contains(&month).then_some((year, month))
}

/// First instant after the expiry month (a card is valid through its last day).
fn end_of(year: i32, month: u8) -> Option<Timestamp> {
    let (y, m) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let date = jiff::civil::date(i16::try_from(y).ok()?, i8::try_from(m).ok()?, 1);
    let ms = date
        .to_zoned(jiff::tz::TimeZone::UTC)
        .ok()?
        .timestamp()
        .as_millisecond();
    Some(Timestamp(ms))
}

/// `(expired, expiring)` active cards.
pub(crate) fn find(items: &[Item], options: &Options) -> (Vec<ItemId>, Vec<ItemId>) {
    let soon = i64::from(options.card_expiring_days) * 86_400_000;
    let (mut expired, mut expiring) = (Vec::new(), Vec::new());
    for item in items.iter().filter(|i| i.deleted_at.is_none()) {
        let ItemKind::Card(card) = &item.kind else {
            continue;
        };
        let Some(end) = card
            .expiry
            .as_deref()
            .and_then(parse_expiry)
            .and_then(|(y, m)| end_of(y, m))
        else {
            continue;
        };
        if end.0 <= options.now.0 {
            expired.push(item.id);
        } else if end.0 - options.now.0 <= soon {
            expiring.push(item.id);
        }
    }
    (expired, expiring)
}
