#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_bridge::{Request, read_frame};

// What the desktop bridge does with every frame from the native host.
fn parse(frame: &[u8]) {
    if serde_json::from_slice::<Request>(frame).is_err() {
        let _ = Request::peek_id(frame);
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw body too, so coverage need not find a valid length prefix first.
    parse(data);
    let mut reader = std::io::Cursor::new(data);
    while let Ok(Some(frame)) = read_frame(&mut reader) {
        parse(&frame);
    }
});
