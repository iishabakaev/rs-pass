//! Import-only YAML event transform; ordinary dev-secret YAML still refuses all tags.

use secrecy::SecretString;
use yaml_rust2::YamlLoader;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::TScalarStyle;
use zeroize::Zeroizing;

use crate::Result;
use crate::document::Document;
use crate::yaml::{MAX_DEPTH, YamlDoc, parse_error, scan_error};

enum Container {
    Mapping { expecting_key: bool },
    Sequence,
}

fn finish_node(containers: &mut [Container]) {
    if let Some(Container::Mapping { expecting_key }) = containers.last_mut() {
        *expecting_key = !*expecting_key;
    }
}

fn decrypt_scalar(
    event: Event,
    containers: &[Container],
    password: &SecretString,
) -> Result<Event> {
    let Event::Scalar(value, _, anchor, Some(tag)) = event else {
        return Ok(event);
    };
    if tag.handle != "!" || tag.suffix != "vault" {
        return Err(parse_error("tags other than !vault are not supported"));
    }
    if matches!(
        containers.last(),
        Some(Container::Mapping {
            expecting_key: true
        })
    ) {
        return Err(parse_error("!vault mapping keys are not supported"));
    }
    let plain = super::ansible_vault_decrypt(value.as_bytes(), password)?;
    let text = core::str::from_utf8(&plain)
        .map_err(|_| parse_error("ansible-vault inline plaintext is not UTF-8"))?;
    Ok(Event::Scalar(
        text.to_owned(),
        TScalarStyle::DoubleQuoted,
        anchor,
        None,
    ))
}

pub(super) fn decrypt(file: &[u8], password: &SecretString) -> Result<Zeroizing<Vec<u8>>> {
    let text = core::str::from_utf8(file).map_err(|_| parse_error("not UTF-8"))?;
    let mut parser = Parser::new_from_str(text);
    let mut loader = YamlLoader::default();
    let mut containers = Vec::new();
    let mut documents = 0usize;
    let mut found_vault = false;
    loop {
        let (event, mark) = parser.next_token().map_err(|error| scan_error(&error))?;
        found_vault |= matches!(&event, Event::Scalar(_, _, _, Some(_)));
        let event = decrypt_scalar(event, &containers, password)?;
        match &event {
            Event::StreamEnd => break,
            Event::DocumentStart => {
                documents += 1;
                if documents > 1 {
                    return Err(parse_error("expected exactly one document"));
                }
            }
            Event::Alias(_) => return Err(parse_error("aliases are not supported")),
            Event::SequenceStart(_, Some(_)) | Event::MappingStart(_, Some(_)) => {
                return Err(parse_error("tags on collections are not supported"));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                containers.push(if matches!(event, Event::MappingStart(..)) {
                    Container::Mapping {
                        expecting_key: true,
                    }
                } else {
                    Container::Sequence
                });
                if containers.len() > MAX_DEPTH {
                    return Err(parse_error(format!("nesting deeper than {MAX_DEPTH}")));
                }
            }
            Event::SequenceEnd | Event::MappingEnd => {
                containers.pop();
                finish_node(&mut containers);
            }
            Event::Scalar(..) => finish_node(&mut containers),
            _ => {}
        }
        loader.on_event(event, mark);
    }
    if !found_vault {
        return Err(parse_error("no inline !vault values found"));
    }
    // The loader withholds the current document on structural errors, including duplicate keys.
    let [root] = loader.documents() else {
        return Err(parse_error("invalid YAML mapping document"));
    };
    Ok(Zeroizing::new(
        YamlDoc::from_yaml(root.clone())?.to_bytes()?,
    ))
}
