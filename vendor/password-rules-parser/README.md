# password-rules-parser 1.1.0-rs-pass.1

Private patch of 1Password’s [1.1.0 archive](https://static.crates.io/crates/password-rules-parser/password-rules-parser-1.1.0.crate) from [commit 853a6e5](https://github.com/1Password/password-rules-parser/tree/853a6e5b24b3901df9b7257ce52890e0d6d2c1bb).
The archive SHA-256 is `80f9f1ea3b803a37c42e84fa581354c8eee6c68b63b4923483d5d5d78286e32a`.
The original [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE) licenses are included. rs-pass uses the MIT option.

The published crate requires `pretty-lint` for terminal diagnostics. The renderer lacks an MIT copyright and permission notice. AutoFill discards the diagnostic and reports a fixed error.

- `Cargo.toml` starts from `Cargo.toml.orig` with a private version, publishing disabled and the renderer and example-only dependencies removed. The examples referenced in upstream documentation remain in the archive.
- `src/error.rs` drops only `PasswordRulesError::to_string_pretty` and its imports. Error positions, expectations and plain `Display` are unchanged.
- `src/lib.rs` retains the upstream parser and its tests.

Recheck each upstream release for a build without the renderer. Before switching back, compare valid and invalid rules, run the generator and AutoFill tests, and review the mobile dependency graphs and notices.
