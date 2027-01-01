# Dev secrets quickstart

Keep secrets in your repository encrypted, readable by everyone with access to a vault. Command line only.

```sh
rs-pass secrets encrypt config.yaml -o config.rs-pass.yaml   # values encrypted, keys readable
rs-pass secrets edit config.rs-pass.yaml                     # opens $EDITOR, re-encrypts changes
rs-pass secrets exec-env app.rs-pass.env -- ./run.sh         # values as environment variables
rs-pass secrets decrypt config.rs-pass.yaml                  # to stdout
```

- Everyone who can open the vault (members, their devices) decrypts; add more people with `--recipient <their secrets pubkey>`.
- Instead of a value, `rs-pass://<vault>/<item>/<field>` points at a vault item: one secret reused across repositories, rotated in one place.
- Readable diffs: `git config diff.rs-pass.textconv "rs-pass secrets decrypt"` and `*.rs-pass.* diff=rs-pass` in `.gitattributes`.
- Coming from ansible-vault: `rs-pass secrets import ansible-vault <file>`; from sops: `sops -d file | rs-pass secrets encrypt - --format yaml`.

Details: [dev-secrets.md](../dev-secrets.md).
