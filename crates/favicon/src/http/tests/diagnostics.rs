//! Fetch outcomes never disclose the account sites or responses.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use super::{Fetch, HttpFetcher, PNG, Site, serve};

#[test]
fn outcome_events_preserve_icons_and_redirect_refusals_without_site_data() {
    let site = Site::from_url(
        "https://private-favicon.example.com/private-item?private-query=private-value",
    )
    .expect("site");
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("off,rs_pass_favicon=debug")
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let port = serve("/icon.png", 2);
        let icon = HttpFetcher::local(port).icon(&site).expect("PNG");
        assert_eq!(icon.bytes.as_slice(), PNG);
        assert_eq!(icon.mime, "image/png");

        let port = serve("http://private-rejected.example.net/private-response", 1);
        assert!(HttpFetcher::local(port).icon(&site).is_none());
    });

    let text = capture.text();
    let events: Vec<_> = text
        .lines()
        .map(|line| {
            let (level, event) = line
                .split_once("rs_pass_favicon::http: ")
                .expect("favicon target");
            assert_eq!(level.trim(), "DEBUG");
            event
        })
        .collect();
    assert_eq!(
        events,
        [
            "favicon fetch started",
            "favicon fetch completed available=true",
            "favicon fetch started",
            "favicon fetch completed available=false",
        ]
    );
    assert!(!text.contains("private-"));
    assert!(!text.contains("127.0.0.1"));
    assert!(!text.contains("image/png"));
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}
