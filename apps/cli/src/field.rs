//! Item fields addressed by name (`--field`, `--set`, prompts).

pub(crate) mod custom;

use std::borrow::Cow;

use anyhow::bail;
use rs_pass_model::{
    FieldInput, FieldKey, FieldKind, FieldRef, Item, SecretText, UrlMatch, UrlRule,
};

use crate::kind;

/// Shown instead of secret values.
pub(crate) const MASK: &str = "********";

#[derive(Debug)]
pub(crate) struct Field<'a> {
    pub(crate) name: Cow<'a, str>,
    pub(crate) secret: bool,
    pub(crate) value: Option<Cow<'a, str>>,
    /// Typed form of `value` (JSON output).
    pub(crate) shape: Shape<'a>,
}

/// What `Field::value` is the text of.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Shape<'a> {
    Text,
    List(&'a [String]),
    Urls(&'a [UrlMatch]),
}

impl<'a> Field<'a> {
    pub(crate) fn of<T: FieldValue>(name: &'static str, value: &'a T) -> Self {
        Self {
            name: Cow::Borrowed(name),
            secret: T::SECRET,
            value: value.read(),
            shape: value.shape(),
        }
    }

    /// Model field as text: lists comma-separated, URLs as `url[::rule]`. An empty value of a
    /// field that cannot be unset reads as none.
    pub(crate) fn model(name: &'static str, key: FieldKey, value: FieldRef<'a>) -> Self {
        let shape = match value {
            FieldRef::List(l) => Shape::List(l),
            FieldRef::Urls(u) => Shape::Urls(u),
            FieldRef::Text(_) | FieldRef::Secret(_) => Shape::Text,
        };
        let text = match value {
            FieldRef::Text(v) => v.map(Cow::Borrowed),
            FieldRef::Secret(v) => v.map(|s| Cow::Borrowed(s.expose())),
            FieldRef::List(l) => Some(Cow::Owned(l.join(", "))),
            FieldRef::Urls(u) => Some(Cow::Owned(urls_text(u))),
        };
        Self {
            name: Cow::Borrowed(name),
            secret: key.secret(),
            value: text.filter(|v| !key.required || !v.is_empty()),
            shape,
        }
    }

    /// Display form: secrets masked unless `reveal`.
    pub(crate) fn shown(&self, reveal: bool) -> Option<&str> {
        let value = self.value.as_deref()?;
        Some(if self.secret && !reveal { MASK } else { value })
    }
}

/// A struct field that reads and writes as text.
pub(crate) trait FieldValue {
    const SECRET: bool;
    fn read(&self) -> Option<Cow<'_, str>>;
    fn write(&mut self, value: Option<String>);
    fn shape(&self) -> Shape<'_> {
        Shape::Text
    }
}

impl FieldValue for Option<String> {
    const SECRET: bool = false;
    fn read(&self) -> Option<Cow<'_, str>> {
        self.as_deref().map(Cow::Borrowed)
    }
    fn write(&mut self, value: Option<String>) {
        *self = value;
    }
}

impl FieldValue for String {
    const SECRET: bool = false;
    fn read(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.as_str())).filter(|v| !v.is_empty())
    }
    fn write(&mut self, value: Option<String>) {
        *self = value.unwrap_or_default();
    }
}

impl FieldValue for Option<SecretText> {
    const SECRET: bool = true;
    fn read(&self) -> Option<Cow<'_, str>> {
        self.as_ref().map(|v| Cow::Borrowed(v.expose()))
    }
    fn write(&mut self, value: Option<String>) {
        *self = value.map(SecretText::from);
    }
}

impl FieldValue for SecretText {
    const SECRET: bool = true;
    fn read(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.expose())).filter(|v| !v.is_empty())
    }
    fn write(&mut self, value: Option<String>) {
        *self = SecretText::from(value.unwrap_or_default());
    }
}

/// Comma-separated.
impl FieldValue for Vec<String> {
    const SECRET: bool = false;
    fn read(&self) -> Option<Cow<'_, str>> {
        Some(Cow::<str>::Owned(self.join(", "))).filter(|v| !v.is_empty())
    }
    fn shape(&self) -> Shape<'_> {
        Shape::List(self)
    }
    fn write(&mut self, value: Option<String>) {
        *self = split_list(value.as_deref());
    }
}

/// Text from flags or prompts as the value of model field `key`; `current` is its stored value.
pub(crate) fn input(
    key: FieldKey,
    current: Option<FieldRef<'_>>,
    value: Option<String>,
) -> FieldInput {
    match key.kind {
        FieldKind::Text => FieldInput::Text(value),
        FieldKind::Secret => FieldInput::Secret(value.map(SecretText::from)),
        FieldKind::List => FieldInput::List(split_list(value.as_deref())),
        FieldKind::Urls => {
            let old = match current {
                Some(FieldRef::Urls(urls)) => urls,
                _ => &[],
            };
            FieldInput::Urls(parse_urls(old, value.as_deref()))
        }
    }
}

/// Comma-separated `url[::rule]` (`docs/product/cli.md`); `domain` is not written out.
fn urls_text(urls: &[UrlMatch]) -> String {
    let urls: Vec<String> = urls
        .iter()
        .map(|u| match u.rule {
            UrlRule::Domain => u.url.clone(),
            rule => format!("{}::{}", u.url, rule.name()),
        })
        .collect();
    urls.join(", ")
}

/// Inverse of [`urls_text`]. Without a rule a kept URL keeps its own, a new one matches by
/// domain (`add`/`edit --url` append the vault's default rule first).
fn parse_urls(old: &[UrlMatch], value: Option<&str>) -> Vec<UrlMatch> {
    split_list(value)
        .into_iter()
        .map(|entry| {
            let (url, rule) = split_rule(&entry);
            let rule = rule.unwrap_or_else(|| {
                old.iter()
                    .find(|u| u.url == url)
                    .map_or(UrlRule::Domain, |u| u.rule)
            });
            UrlMatch {
                url: url.to_owned(),
                rule,
            }
        })
        .collect()
}

/// `url::rule` → (url, rule); a suffix that names no rule is part of the URL (regexes may
/// contain `::`).
pub(crate) fn split_rule(entry: &str) -> (&str, Option<UrlRule>) {
    match entry.rsplit_once("::") {
        Some((url, name)) => match UrlRule::from_name(name) {
            Some(rule) => (url.trim(), Some(rule)),
            None => (entry, None),
        },
        None => (entry, None),
    }
}

fn split_list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Prompt text of field `name`: a readable name, then input hints and `optional` in
/// parentheses (`one-time code (otpauth:// URI or base32 key, optional)`).
pub(crate) fn prompt_label(name: &str, optional: bool) -> String {
    let (text, hint) = match name {
        "otpauth" => ("one-time code", Some("otpauth:// URI or base32 key")),
        "urls" => ("websites", Some("comma-separated")),
        "tags" | "hosts" => (name, Some("comma-separated")),
        "body" => ("note", None),
        "private_key" => ("private key", Some("paste; or --from-file")),
        _ => (name, None),
    };
    let text = text.replace('_', " ");
    let notes: Vec<&str> = hint
        .into_iter()
        .chain(optional.then_some("optional"))
        .collect();
    if notes.is_empty() {
        text
    } else {
        format!("{text} ({})", notes.join(", "))
    }
}

/// Accepts `private-key`, `Private_Key` for `private_key`.
pub(crate) fn normalize(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

/// All fields in display and prompt order: title, kind fields, tags, notes, custom.
pub(crate) fn item_fields(item: &Item) -> Vec<Field<'_>> {
    let mut out = vec![Field::of("title", &item.title)];
    out.extend(kind::fields(&item.kind));
    out.push(Field::of("tags", &item.tags));
    out.push(Field::of("notes", &item.notes));
    out.extend(item.custom.iter().map(|c| Field {
        name: Cow::Borrowed(c.label.as_str()),
        secret: custom::is_secret(c.kind),
        value: c.value.read(),
        shape: Shape::Text,
    }));
    out
}

pub(crate) fn find<'a>(fields: &'a [Field<'a>], name: &str) -> Option<&'a Field<'a>> {
    let name = normalize(name);
    fields.iter().find(|f| normalize(&f.name) == name)
}

/// Set a field by name; `None` clears it.
///
/// # Errors
/// Unknown field for this item kind.
pub(crate) fn set(item: &mut Item, name: &str, value: Option<String>) -> anyhow::Result<()> {
    let key = normalize(name);
    match key.as_str() {
        "title" => item.title.write(value),
        "tags" => item.tags.write(value),
        "notes" => item.notes.write(value),
        _ if kind::has_field(&item.kind, &key) => kind::set(&mut item.kind, &key, value)?,
        _ => match item.custom.iter_mut().find(|c| normalize(&c.label) == key) {
            Some(custom) => custom.value.write(value),
            None => bail!(
                "{} items have no field {name:?}",
                kind::name(item.kind.item_type())
            ),
        },
    }
    Ok(())
}

pub(crate) fn is_secret(item: &Item, name: &str) -> bool {
    find(&item_fields(item), name).is_some_and(|f| f.secret)
}

#[cfg(test)]
mod tests {
    use super::prompt_label;

    #[test]
    fn prompts_name_the_input_format() {
        assert_eq!(
            prompt_label("otpauth", true),
            "one-time code (otpauth:// URI or base32 key, optional)"
        );
        assert_eq!(
            prompt_label("otpauth", false),
            "one-time code (otpauth:// URI or base32 key)"
        );
        assert_eq!(
            prompt_label("urls", true),
            "websites (comma-separated, optional)"
        );
        assert_eq!(
            prompt_label("tags", true),
            "tags (comma-separated, optional)"
        );
        assert_eq!(prompt_label("body", true), "note (optional)");
        assert_eq!(prompt_label("postal_code", true), "postal code (optional)");
        assert_eq!(prompt_label("title", false), "title");
    }
}
