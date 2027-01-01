Synthetic test data. Encrypted with ansible-core 2.21.5:
`ansible-vault encrypt --vault-password-file pw plain.yaml` (1.1) and `--vault-id prod@pw` (1.2).
Password (test only): `fixture-password-1`.

`inline.yaml` combines `ansible-vault encrypt_string --stdin-name <key>` output
for `123` (1.1), `first\nsecond\n` (1.2, `--vault-id prod@pw`) and the literal
`{{ lookup('env', 'TOKEN') }}` (1.1), `false` and `null` (1.1), plus ordinary YAML and
an untagged vault header. `non-utf8.vault` encrypts one byte, `0xff`, using whole-file
`ansible-vault encrypt`. Both fixtures use the same password and ansible-core version above.
