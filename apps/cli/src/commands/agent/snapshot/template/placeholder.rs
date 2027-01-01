//! Allocation-free literal/placeholder tokenization, also exercised by the fuzz target.

pub(super) enum Part<'a> {
    Text(&'a str),
    Field(&'a str),
}

pub(super) fn parts(mut text: &str) -> impl Iterator<Item = Result<Part<'_>, &'static str>> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let Some(start) = text.find("{{") else {
            return Some(Ok(Part::Text(std::mem::take(&mut text))));
        };
        if start > 0 {
            let (literal, rest) = text.split_at(start);
            text = rest;
            return Some(Ok(Part::Text(literal)));
        }
        let rest = &text[2..];
        if let Some(rest) = rest.strip_prefix("{{") {
            text = rest;
            Some(Ok(Part::Text("{{")))
        } else if let Some((name, rest)) = rest.split_once("}}") {
            text = rest;
            Some(Ok(Part::Field(name)))
        } else {
            text = "";
            Some(Err("agent template has an unclosed placeholder"))
        }
    })
}
