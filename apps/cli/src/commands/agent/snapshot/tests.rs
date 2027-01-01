use std::os::unix::fs::{MetadataExt as _, symlink};

use super::*;
use crate::commands::agent::references::MAX_TOKEN_BYTES;

#[test]
fn publication_keeps_unchanged_inode_and_never_follows_a_replaced_output_symlink() {
    let parent = tempfile::tempdir().expect("parent");
    let path = parent.path().join("rendered");
    let output = Output::create(&path, OUTPUT).expect("private output");
    let first = br#"{"PASSWORD":"first"}"#;
    assert!(output.publish(first).expect("initial snapshot"));
    let inode = std::fs::metadata(path.join(OUTPUT))
        .expect("published")
        .ino();
    assert!(!output.publish(first).expect("same snapshot"));
    assert_eq!(
        std::fs::metadata(path.join(OUTPUT))
            .expect("unchanged")
            .ino(),
        inode
    );
    let target = parent.path().join("unrelated");
    std::fs::write(&target, "must stay").expect("unrelated file");
    std::fs::remove_file(path.join(OUTPUT)).expect("remove owned snapshot");
    symlink(&target, path.join(OUTPUT)).expect("replaced snapshot");
    assert!(output.publish(br#"{"PASSWORD":"second"}"#).is_err());
    output.close().expect("cleanup");
    assert!(!path.exists());
    assert_eq!(
        std::fs::read_to_string(target).expect("target"),
        "must stay"
    );
}

#[test]
fn encoded_size_limit_refuses_escaping_expansion_and_cleans_output() {
    let parent = tempfile::tempdir().expect("parent");
    let path = parent.path().join("rendered");
    let output = Output::create(&path, OUTPUT).expect("private output");
    let mut json = JsonBuffer(Zeroizing::new(Vec::with_capacity(MAX_BYTES)));
    let value = Zeroizing::new("\0".repeat(MAX_BYTES / 6 + 1));
    assert!(serde_json::to_writer(&mut json, &value.as_str()).is_err());
    assert!(json.0.len() <= MAX_BYTES);
    drop(output);
    assert!(!path.exists());
}

#[test]
fn token_reads_reject_nonregular_files_and_bound_growth() {
    let parent = tempfile::tempdir().expect("parent");
    let fifo = parent.path().join("token-fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("FIFO");
    assert!(unix::read_regular(&fifo, MAX_TOKEN_BYTES, false).is_err());
    assert!(unix::read_regular(parent.path(), MAX_TOKEN_BYTES, false).is_err());
    let token = parent.path().join("large-token");
    std::fs::write(&token, vec![b'A'; MAX_TOKEN_BYTES + 1]).expect("oversized token");
    assert!(unix::read_regular(&token, MAX_TOKEN_BYTES, false).is_err());
}
