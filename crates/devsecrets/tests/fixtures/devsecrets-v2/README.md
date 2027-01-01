# Dev-secret metadata V2 compatibility fixture

`sample.json` is frozen V2 test data. Never regenerate it when changing readers or writers.
Its fixed test-only wrapping key, vault UUID and expected plaintext are documented with
[the V1 fixture](../devsecrets-v1/README.md); both fixtures use that same key ring.
Each file has its own random file identity, data key and nonces.

This golden file pins the V2 canonical metadata and authenticated integrity encoding,
including the JSON format tag and complete vault-recipient map. The reader test verifies
plaintext and roster, confirms byte-identical unchanged editing, and permits verified
roster-preserving rotation. No fixture generator or ignored test is retained.
