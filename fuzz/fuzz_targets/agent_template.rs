#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../apps/cli/src/commands/agent/snapshot/template/placeholder.rs"]
mod placeholder;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut size = 0usize;
    let mut parts = placeholder::parts(text);
    while let Some(part) = parts.next() {
        match part {
            Ok(placeholder::Part::Text(literal)) => size += literal.len(),
            Ok(placeholder::Part::Field(name)) => size += name.len(),
            Err(_) => {
                assert!(
                    parts.next().is_none(),
                    "scanner stops after malformed input"
                );
                break;
            }
        }
        assert!(size <= data.len(), "tokenization never grows the input");
    }
});
