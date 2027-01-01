# Dev-secret metadata V1 compatibility fixture

`sample.json` is frozen test data. Never regenerate it when changing readers or writers.
It uses the V1 construction from `7a4d22d`: per-value committing AEAD, the leaf-only
SHA-256 digest sealed under `Aad::dev_digest`, and unauthenticated recipient metadata.
The fixture was generated once from that construction before the V2 compatibility test
was installed. File identity, data key and nonces are random; the wrapping key below
is intentionally public.

TEST ONLY. This key and plaintext must never be used for real credentials.

- Vault UUID: `31313131-3131-3131-3131-313131313131` (16 bytes `0x31`).
- Vault wrapping key: 32 bytes `0x42`; epoch `1`.
- Plaintext: `{"secret":"TEST-ONLY-FIXTURE","count":7,"ref":"rs-pass://-/missing/password"}`.

The test key ring uses `Kek::from_bytes` only to construct those fixed symmetric bytes;
`wrap_key`/`unwrap_key` and `Aad::data_key_vault` are the ordinary V1 vault-wrap operations.
There are no user-key recipients or service tokens. The reference stays literal.

The compatibility test proves old plaintext remains readable, source-derived rotation
is refused, and an explicitly supplied complete roster migrates to V2 with a new data
key and the same file identity. No fixture generator or ignored test is retained.
