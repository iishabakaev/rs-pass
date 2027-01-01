//! Text of native dialogs in the UI language (`app_set_locale`); English until the UI
//! reports its language.

use std::sync::atomic::{AtomicBool, Ordering};

static RUSSIAN: AtomicBool = AtomicBool::new(false);

/// UI languages (`ui/src/lib/i18n.ts`); unknown codes fall back to English.
pub(crate) fn set_locale(locale: &str) {
    RUSSIAN.store(locale == "ru", Ordering::Relaxed);
}

/// The variant for the current UI language.
pub(crate) fn tr(en: &'static str, ru: &'static str) -> &'static str {
    if RUSSIAN.load(Ordering::Relaxed) {
        ru
    } else {
        en
    }
}

/// `tr` for templates: every `{}` is replaced by the next argument, in order.
pub(crate) fn trf(en: &'static str, ru: &'static str, args: &[&str]) -> String {
    fill(tr(en, ru), args)
}

fn fill(template: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let mut args = args.iter();
    let mut parts = template.split("{}").peekable();
    while let Some(part) = parts.next() {
        out.push_str(part);
        if parts.peek().is_some() {
            out.push_str(args.next().copied().unwrap_or_default());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn templates_fill_in_order() {
        assert_eq!(super::fill("в {} г {}", &["1", "2"]), "в 1 г 2");
        assert_eq!(super::fill("a {} b {}", &["1"]), "a 1 b ");
        assert_eq!(super::fill("no args", &[]), "no args");
    }
}
