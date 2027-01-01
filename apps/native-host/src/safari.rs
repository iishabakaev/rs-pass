//! Safari: its app extension starts the host once per message (`browser.runtime.
//! sendNativeMessage` has no long-lived port): one native-messaging frame in, the matching
//! response out, then exit. Desktop events (lock, unlock) do not reach Safari.

use std::io::{Read, Write};

use rs_pass_bridge::{
    ErrorCode, Request, Response, read_frame, read_native, write_frame, write_native,
};
use zeroize::Zeroizing;

use crate::relay::Link;

/// Origin of the Safari extension: Safari passes none, and only its signed app extension starts
/// the host with `--safari` (same-user processes are out of scope, as for the other browsers).
pub(crate) const ORIGIN: &str = "safari-web-extension://dev.rs-pass/";

pub(crate) fn one_request(
    mut stdin: impl Read,
    mut stdout: impl Write,
    connect: impl FnOnce() -> Option<Link>,
) -> anyhow::Result<()> {
    let Some(frame) = read_native(&mut stdin)? else {
        return Ok(());
    };
    let frame = Zeroizing::new(frame);
    let id = Request::peek_id(&frame);
    let reply = match connect() {
        Some(mut link) => {
            write_frame(&mut link.writer, &frame)?;
            answer(&mut link.reader, id)?
        }
        None => None,
    };
    let reply = match (reply, id) {
        (Some(reply), _) => reply,
        (None, Some(id)) => Zeroizing::new(serde_json::to_vec(&Response::error(
            id,
            ErrorCode::DesktopNotRunning,
        ))?),
        (None, None) => return Ok(()),
    };
    write_native(&mut stdout, &reply)?;
    Ok(())
}

/// The desktop's reply to request `id`; events before it are dropped. `None` if the desktop
/// closed the connection first.
fn answer(reader: &mut impl Read, id: Option<u64>) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    while let Some(frame) = read_frame(reader)? {
        let frame = Zeroizing::new(frame);
        if Request::peek_id(&frame) == id {
            return Ok(Some(frame));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rs_pass_bridge::{read_native, write_frame, write_native};

    use super::*;

    fn native(json: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_native(&mut out, json.as_bytes()).expect("frame");
        out
    }

    fn desktop(frames: &[&str]) -> Link {
        let mut replies = Vec::new();
        for f in frames {
            write_frame(&mut replies, f.as_bytes()).expect("frame");
        }
        Link {
            reader: Box::new(Cursor::new(replies)),
            writer: Box::new(std::io::sink()),
        }
    }

    fn run(request: &str, link: Option<Link>) -> Option<String> {
        let mut out = Vec::new();
        one_request(Cursor::new(native(request)), &mut out, || link).expect("run");
        let frame = read_native(&mut Cursor::new(out)).expect("read")?;
        Some(String::from_utf8(frame).expect("utf8"))
    }

    #[test]
    fn answers_the_one_request_and_skips_events() {
        let link = desktop(&[
            r#"{"event":"locked"}"#,
            r#"{"id":7,"result":{"paired":true}}"#,
        ]);
        let reply = run(r#"{"id":7,"method":"status"}"#, Some(link));
        assert_eq!(
            reply.as_deref(),
            Some(r#"{"id":7,"result":{"paired":true}}"#)
        );
    }

    #[test]
    fn desktop_not_running_is_an_error_reply() {
        let reply = run(r#"{"id":3,"method":"status"}"#, None).expect("reply");
        assert!(reply.contains("desktop_not_running") && reply.contains(r#""id":3"#));
        let closed = run(r#"{"id":4,"method":"status"}"#, Some(desktop(&[]))).expect("reply");
        assert!(closed.contains("desktop_not_running"));
    }
}
