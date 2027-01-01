// Isolation hook: every IPC message passes here before reaching Rust.
// Validation lives in Rust commands; this stays a pass-through.
window.__TAURI_ISOLATION_HOOK__ = (payload) => payload;
