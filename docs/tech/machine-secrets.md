# Machine secrets

Implementation of `docs/product/machine-secrets.md` v1: service accounts, the machine API (`rs-pass service`), `connect` for Kubernetes (External Secrets Operator webhook provider), access audit. The server stays zero-knowledge: machines decrypt themselves.

## Service account

- A member of shared vaults like a person (`sharing.md` § Membership): own `user_id` and user keyset (X-Wing + Ed25519), added with `Add` + `Rotate`, any role; removed with `Remove` (keys rotate). No password, no Secret Key, no personal vault.
- Created by a vault owner (`Vault::create_service_account(name, role)`): fresh keyset and `user_id`, one device (random device id and Ed25519 device key) whose certificate the service account's own user key signs (`DeviceCert.user_id` = its id). The local alias (meta `sa.<user_id hex>`) is not synced. The creation name is also the device certificate's plaintext `name`, with `platform = "service"`; the server receives and stores that signed public certificate at login, and syncing members can read it. Adding an account under a different local alias does not change its certificate.
- Token, shown once: `rsst1-` + base32 (lowercase, unpadded) of CBOR `{0: user_id, 1: seeds[64], 2: device_id, 3: device_seed, 4: server, 5: vaults, 6: cert, 7: anchors}`. The combined seeds are X-Wing seed followed by Ed25519 seed; each anchor is `{0: vault_id, 1: genesis_signing_key}` and pins that vault's membership authority. The `server` field is its URL; `cert` is the device certificate CBOR. All key material is generated, never derived (`crypto.md` § Key hierarchy: wrap, never derive). Secret: never logged, zeroized; whoever holds it reads (or writes, with editor role) the vaults it is a member of.
- One device per token: run one writer at a time (two writers on one device log fork it); any number of read-only `connect` replicas is fine (they never push).
- Rotate a token: create a new service account, update the secret in the cluster, remove the old one. Revoke: remove the member (`vault service-account remove`); its device is refused by the server at the next login and new items are sealed to keys it lacks.
- Server only (v1): the machine API needs an always-reachable transport; folder and P2P vaults cannot add service accounts.

## Machine API

- `ServiceAccount::parse(text)` verifies the device certificate against the user signing key and requires its member ID, device ID and device key to match the token. The parsed token provides the relay URL, allowed vault IDs and pinned membership anchors.
- Local cache: a fresh, uniquely named cache directory per open under the selected state root (`connect --state`, default a temporary directory), header built from the service account's keyset wrapped under a random cache KEK kept only in memory (`ServiceAccount::open`): closing the vault drops its cache directory. A crash can leave encrypted cache files with no persistent cache key. Simultaneous readers can share the state root without touching existing files. Restart opens a fresh cache and pulls from the relay. So `rs-pass service read <ref>...` and `service exec-env --env NAME=<ref>...` take every reference in one process: each vault named is pulled once (one server login, an audit entry for each device-log read serving frames), however many fields it supplies.
- Sync: as a member device (`sync.md` § Server transport); never pushes (no own records; a login only). Reads: `Vault::get` / field lookup like `rs-pass read`.

## Repository secret files

`rs-pass service secrets` adapts the token to the existing `devsecrets::KeyRing`. `pubkey` prints `ServiceAccount::member_key().public`; owners add it through the normal user-recipient path. `ServiceAccount::open_user_data_key` calls the existing HPKE data-key opener with the account keyset and file id ([crypto.md](crypto.md#dev-secret-files)). No new recipient kind, token version, file format or cryptographic construction is introduced. The machine ring has no vault-key unwrap: a file must explicitly address the account's public key even if the account belongs to its vault.

Inline decryption and public-key export parse the token locally and create no vault cache or network connection. `decrypt --resolve`, `exec-env` and `exec-file` resolve references through the same machine reader as `service read`; its state directory is created lazily on the first referenced vault, each vault is opened once per process, and token-listed vault ids/prefixes, item lookups and server membership checks remain unchanged. Integrity and value checks complete before file output or child startup. Children lose the inherited token environment variable, including the Unix FIFO path; explicit `exec-env` file values are applied afterwards. Offline recipient access remains possible after membership removal; revocation guidance is in [dev-secrets.md](../product/dev-secrets.md#service-account-files).

## Host agent

`apps/cli/src/commands/agent` reuses the service account and machine reference reader. Both file snapshots and environment delivery support Unix and Windows. Each polling cycle rereads a bounded token (64 KiB, regular file; symlinks to regular token files are allowed for credential mounts), then creates a new `Reader` with throwaway caches. Each referenced vault is pulled once in that cycle. For snapshot delivery, the worker only returns zeroizing snapshot bytes; publication and output-directory ownership remain on the async task. Cancelling a read cannot publish later. Unix SIGINT/SIGTERM or Windows console Ctrl+C/Ctrl+Break handlers are installed before output creation; shutdown removes output before the runtime waits up to one second for a blocking reader. A read still running after cancellation may have its encrypted cache left by process termination; its random cache KEK is memory-only.

Unix accepts only a new directory (0700 at creation); `NamedTempFile` stages a 0600 file in it, syncs it, then atomically renames over `secrets.json`. The previous Unix snapshot is compared through a bounded nonblocking regular-file read without following a replaced output symlink. Windows uses the UI-independent `rs-pass-secret-staging` snapshot guard: creation-time protected current-user-only ACLs on the new directory and every staged file, owner/DACL and persistent-ACL verification before plaintext, a held directory handle without delete sharing, bounded zeroizing output comparison through a no-reparse regular handle, sync and atomic replacement. An existing directory is never adopted. Replacement or cleanup can fail when a reader denies delete sharing; those failures cannot report success. Same-user and privileged access remain outside the ACL guarantee. No plaintext enters stdout, error context or events; failures use fixed text with `CLI-AGENT-*` codes. Fresh field values, serialized JSON and comparison buffers are zeroized on drop; JSON and bounded reads preallocate their maximum capacity so growth does not leave plaintext in replaced allocations. The existing vault parsers retain their normal memory-handling limits. This is not a synchronized transaction across several vaults or a revocation of copies already read. Lifecycle, limits and crash cleanup: [product contract](../product/machine-secrets.md#host-agent).

`--secrets-file` selects the existing dev-secrets decryptor and service-account `KeyRing` instead of named JSON fields. Each worker rereads a bounded regular source (16 MiB, nonblocking on Unix, credential-mount symlinks allowed), opens the token's explicit user recipient and verifies the complete document before resolving references or returning plaintext. The format is fixed at startup from the source name or `--format`; the output basename follows the format. The source is never rewritten. Decryptor errors are replaced with fixed agent text so parse details, document paths and references cannot escape. Inline-only decryption creates no server cache and remains possible after server membership removal.

Agent reference resolution is opt-in, one level, with per-cycle budgets in the service key ring: 4096 lookups, 4096 bytes per reference and 16 MiB cumulative UTF-8 values before the additional document copy. Each cycle owns a new machine reader; references share one pull per vault. The decryptor's zeroizing result is limited to 16 MiB before publication. Its document parsers and serializer retain their existing allocations and memory-handling limits; this does not introduce a streaming or allocation-bounded decryptor. Output publication, cancellation and cleanup use the same path as named fields.

`--template` uses the named-field reader and publishes `secrets.txt`. A bounded zeroizing regular-file read is validated as UTF-8; a complete placeholder scan checks names against the declared bindings before credentials or network access. After resolving every binding, a second scan computes the checked rendered length, and a final scan copies borrowed literal/value slices into one exact-capacity zeroizing buffer. Values are not reparsed. There are no intermediate plaintext strings or parsed fragment arrays. This small literal substitutor is intentional: a general template engine's expression system and intermediate value allocations do not fit this restricted syntax and plaintext-memory contract. No dependency or file-format change is required. Raw insertion does not make values safe for a target configuration language; callers own that encoding choice. All snapshot ownership and lifecycle behavior stays in the existing async publication task.

`--env` selects a separate direct-child lifecycle and creates no output directory. It reuses static binding validation and the bounded fresh-value resolver; reserved token-variable bindings fail before credentials, and NUL values fail before spawn or replacement. Only the async task owns the Tokio child. Signal and child-exit branches precede worker completion, including during a stalled blocking read. A cancelled worker cannot launch a child. On Unix, changed values use SIGTERM, a one-second wait, then kill and reap before replacement; queued signals are checked again before spawn. Unchanged values retain the child but still perform fresh membership checks. `kill_on_drop` provides a fallback on unexpected task failure. Numeric child exits are propagated only after the async state and runtime have been dropped. Process-builder OS-string copies are dropped immediately after spawn, but are not zeroizing; the OS child environment has its normal memory-handling limits. The contract deliberately supervises only the direct foreground process, not its descendants; process-tree and crash handling belong to the service supervisor. Windows uses Tokio console Ctrl+C/Ctrl+Break listeners installed before the first read and immediate direct-process termination followed by wait before replacement or shutdown. Windows rejects case-insensitive duplicate/reserved token bindings and executables without an explicit `.exe` before reading credentials. Its token-file reader checks regular-file metadata before and after opening, then reads at most 64 KiB plus one byte; token-file symlinks to regular files are allowed. Windows snapshot inputs reuse regular-file checks before and after open and bounded reads; source symlinks to regular files remain allowed. No shell, process-group FFI, Windows service integration or new external dependency is introduced.

## connect

`rs-pass connect` (also container image `rs-pass-connect`): holds one service account token, syncs its vaults every `--refresh` (default 60 s), serves values over HTTPS to cluster clients.

- `--listen` defaults to `127.0.0.1:8181`. Plain HTTP requires loopback. Off loopback, including the image default `0.0.0.0:8181`, provide a PEM chain via `--tls-cert` and a private key via `--tls-key`. Mount the image’s files at `/run/secrets/tls/tls.crt` and `/run/secrets/tls/tls.key`. See [transport policy](post-quantum.md#transport-policy) for client and proxy requirements.
- Client auth: `Authorization: Bearer <client token>`; tokens configured by `--client-tokens <file>` (one per line, stored hashed in memory, compared in constant time), each with an optional vault allow-list (`<token> <vault id or prefix>,...`; other vaults → `403`); `#` comments; tokens under 16 characters refused. No token configured → refuse to start.
- `GET /v1/secrets/{vault}/{item}/{field}` → `200 {"value": "<field value>"}`; `vault` = id or unique id prefix (a service account has no vault names); `item` = id or unique exact title (never fuzzy: a new item cannot change what a key resolves to), outside trash; `field` as in `get --field`. `404 {"error":"not_found"}`, `401 unauthorized`, `403 forbidden`, `503 unavailable` (vault awaiting first sync or fresh authorization). Same lookup for `rs-pass service read`.
- `GET /v1/secrets/{vault}/{item}` → `200 {"fields": {name: value, ...}}` (all fields, for `dataFrom`).
- `GET /healthz` → `200` when every token-listed vault has a usable cache, otherwise `503`. A membership, device, authentication or pinned-vault refusal drops the affected cache under its read lock. Subsequent refreshes attempt a fresh authorized open. Temporary network errors retain the last successful cache. Ordinary partial device-log errors retain their existing sync behavior.
- External Secrets Operator: `SecretStore` with the webhook provider, `url: https://rs-pass-connect.<ns>.svc:8181/v1/secrets/{{ .remoteRef.key }}`, header `Authorization: Bearer {{ print .auth.token }}` from a k8s secret, `result.jsonPath: "$.value"`; `remoteRef.key` = `<vault>/<item>/<field>`. Example manifests: `docs/product/machine-secrets.md` § Kubernetes.
- Logs: request path template, status, latency, client token label; never values or tokens.

## Go SDK

`sdk/go` is the MPL-2.0 source module `github.com/iishabakaev/rs-pass/sdk/go` (package `rspass`, Go 1.27+). It implements the two read-only connect routes above using Go's standard HTTP, TLS, URL and JSON packages, with no third-party module dependencies. This is a connect client, not an implementation of the cryptographic machine reader. No public module version is published by this change. To use the local checkout from an application's `go.mod`:

```go
require github.com/iishabakaev/rs-pass/sdk/go v0.0.0

replace github.com/iishabakaev/rs-pass/sdk/go => /absolute/path/to/rs-pass/sdk/go
```

```go
client, err := rspass.New("https://connect.example.com", os.Getenv("RS_PASS_CONNECT_TOKEN"), rspass.Options{})
if err != nil {
    return err
}
defer client.Close()
value, err := client.Read(ctx, vaultID, itemID, "password")
if err != nil {
    return err
}
// Pass value directly to the consuming API; do not log it.
```

The caller imports `github.com/iishabakaev/rs-pass/sdk/go` as `rspass`, supplies a `context.Context`, and reads its connect client token from a protected source. A service-account token is refused locally. `Fields(ctx, vaultID, itemID)` requests all fields in one item; separate reads are not a transaction. SDK calls observe connect's current cache, not a fresh relay pull. Removing the connect client token requires reloading/restarting connect under its existing configuration behavior; service membership removal, target-credential rotation and copies already read retain their existing limits.

Every request uses a private `http.Client`/`Transport`; there is no injected round tripper, environment proxy, `.netrc`, redirect follow, certificate-verification bypass, log output or application-level retry. A caller-supplied CA pool is cloned. The default total timeout covers connection, headers and body; context cancellation remains available. Standard Go transport handling of failed idempotent reads is unchanged. Request segments are escaped separately with `url.PathEscape`; standalone dot segments and control characters are refused before network access. The JSON token decoder requires exactly one expected outer property, string values and unique field keys, then EOF. Response bytes are bounded before decoding. Ordinary Go/HTTP/JSON allocations retain plaintext until garbage collection; this does not provide zeroizing or streaming parsing.

`Client` implements `fmt.Formatter` so both client pointers and values hide internals for every format verb. Fixed sentinel errors never wrap `url.Error`, JSON errors or response bodies. `HTTPError` stores only the numeric status; `errors.As` distinguishes statuses. Cancellation and request timeout return `context.Canceled` / `context.DeadlineExceeded`. `Close` drops the retained token reference, releases idle connections and rejects later calls, while in-flight calls retain their own context and credential copy. It does not erase Go strings or cancel those calls. Full behavior and size limits: [product contract](../product/machine-secrets.md#go-sdk-for-connect).

`mise run sdk:go:check` checks formatting without changing files, verifies module metadata, runs `go vet` and tests; the root `mise run check` includes it. `mise run sdk:go:race` additionally checks concurrent use with the race detector and requires the host C compiler. `mise run fmt` includes `sdk:go:fmt`. The task-local Go 1.27.5 toolchain is pinned in `mise.toml`; no global tool configuration changes are needed. Tests use local HTTP/TLS fixtures and exercise public requests, not a deployed connect instance. Go transport contracts: [HTTP client](https://pkg.go.dev/net/http#Client), [Transport](https://pkg.go.dev/net/http#Transport), [URL escaping](https://pkg.go.dev/net/url#PathEscape).

## Python SDK

`sdk/python/rspass` is an MPL-2.0 Python 3.15+ source package for the same two read-only connect routes. It uses only the standard library, with no package-manager or build dependencies. Add `/absolute/path/to/rs-pass/sdk/python` to the application's `PYTHONPATH`, or vendor the complete `rspass` directory and its accompanying `LICENSE` under the project's MPL obligations. Do not put a token in command arguments.

```python
import os
import rspass

with rspass.Client(
    "https://connect.example.com",
    os.environ["RS_PASS_CONNECT_TOKEN"],
    ca_file="/etc/my-app/connect-ca.pem",  # Omit to use system trust roots.
) as client:
    password = client.read(vault_id, item_id, "password")
    fields = client.fields(vault_id, item_id)
    # Use the secrets directly; do not log them.
```

Each read admits a token under the lifecycle lock, then owns a separate `HTTPConnection` or `HTTPSConnection`, closed in `finally`. Concurrent reads do not share a mutable connection or value cache. Closing the client drops its token reference without cancelling admitted reads. `ssl.create_default_context(cafile=...)` loads a private verified context at construction, so replacing the CA file afterwards does not change that client's trust. There is no custom SSL context, verification bypass, proxy, `.netrc`, redirect follow, request retry or logging hook. Socket-operation timeouts retain the standard library's behavior: they do not bound DNS or a slow peer's complete request duration and are not an async cancellation facility.

Literal path segments pass through `urllib.parse.quote(..., safe="")` exactly once. Encoded response bytes are bounded before UTF-8/JSON decoding. JSON uses duplicate-key and nonstandard-number rejection hooks, exactly one expected outer property and complete string validation, including rejection of escaped lone surrogates. This is bounded input, not streaming or zeroizing parsing. HTTP error responses are rejected by numeric status before body reading. `HTTPError.status` distinguishes non-200 statuses; other failures use fixed exported `Error` subclasses. Raw HTTP, SSL, URL and JSON exceptions are not chained into SDK failures. Standard tracebacks and introspection retain normal Python access to local variables; applications must protect their own logging and error-reporting configuration. Full behavior, limits and lifecycle: [product contract](../product/machine-secrets.md#python-sdk-for-connect).

`mise run sdk:python:check` uses task-local Python 3.15.2 and runs standard-library `unittest` public API scenarios with warnings treated as errors. Root `mise run check` includes it. Local HTTP/TLS fixtures validate requests, TLS trust, redirect refusal, format/size failures, socket timeouts and concurrent close; they do not validate a deployed connect service or native Windows runtime. Python contracts: [HTTP connections and blocking-operation timeout](https://docs.python.org/3.15/library/http.client.html#http.client.HTTPConnection), [verified TLS defaults](https://docs.python.org/3.15/library/ssl.html#ssl.create_default_context), [JSON decoding hooks](https://docs.python.org/3.15/library/json.html#json.loads).

### Python direct reader

Run `mise run sdk:python:direct:build` on the target host. Keep the generated UniFFI Python module and matching native library together under `rspass/_native/` when copying the source package. Both come from the same workspace revision. Set `PYTHONPATH` as described above. The connect client loads independently of these files.

```python
from pathlib import Path
from rspass import DirectClient

with DirectClient(Path("/run/credentials/service-token").read_text()) as client:
    vault, = client.vaults()  # This service account was granted one vault.
    password = client.read(vault, "Release / database", "password")
```

The Rust reader creates a temporary cache directory and opens each authorized vault lazily. Each read checks the token's pinned membership chain, syncs with the relay and rejects a round with any device-log verification error. A cached vault retains its verified log cursors across calls. Lookup uses the local scalar reference rules, with a 4096-byte combined limit on the literal item and field. An empty stored string is a valid result. Closing waits for an active read, drops vault handles and requests cache removal. Forced process termination may leave encrypted cache files with process-only wrapping keys. Python strings and UniFFI transfer buffers have their normal memory lifetime. Protect caller-side logs and tracebacks.

`mise run sdk:python:direct:check` runs an isolated CLI owner and a loopback SQLite relay and exercises the native Python bindings through creation, update and removal of a service account grant.

## Ansible lookup

Use `integrations/ansible/lookup_plugins` in the controller's `ANSIBLE_LOOKUP_PLUGINS` and `sdk/python` in its `PYTHONPATH`, both as absolute paths. The plugin runs inside your existing `ansible-core` controller (2.22 with Python 3.15). The checkout supplies the MPL-2.0 lookup and SDK source. Ansible itself comes from the controller environment. Setup follows [Ansible's lookup discovery](https://docs.ansible.com/projects/ansible/latest/plugins/lookup.html) and [controller compatibility matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html#ansible-core-support-matrix).

```yaml
- name: Configure the application
  hosts: app
  tasks:
    - name: Write the application credential
      ansible.builtin.copy:
        content: "{{ lookup('rs_pass_connect', app_vault_id, app_item_id, 'password') }}"
        dest: /etc/my-app/password
        mode: '0600'
      no_log: true
      diff: false
```

The adapter creates one SDK client per lookup and returns an ordinary string as a single Ansible lookup result, without marking it as a template. Use Ansible's default strict lookup error handling. The plugin rejects extra keyword options and emits no application logs. Environment and transport settings follow the [product contract](../product/machine-secrets.md#ansible-connect-lookup).

With `ansible-playbook` available on `PATH`, `mise run integration:ansible:check` exercises plugin discovery, the two lookup forms, literal output, authenticated TLS and fixed errors against a loopback fixture. Run deployed-service validation separately.

## JavaScript SDK

`sdk/javascript/index.mjs` is a dependency-free Node.js 24.22+ ESM source client, MPL-2.0. Import its absolute/relative file path, or vendor the complete `sdk/javascript` directory with its `LICENSE`. The package metadata is private. The separate [direct relay SDK](#direct-relay-sdks) uses WebAssembly.

```javascript
import { readFileSync } from "node:fs";
import { Client, HTTPError } from "/absolute/path/to/rs-pass/sdk/javascript/index.mjs";

const client = new Client("https://connect.example.com", process.env.RS_PASS_CONNECT_TOKEN, {
  ca: readFileSync("/etc/my-app/connect-ca.pem", "utf8"), // Omit for Node's bundled roots.
});
try {
  const password = await client.read(vaultID, itemID, "password", {
    signal: AbortSignal.timeout(5000),
  });
  const fields = await client.fields(vaultID, itemID);
  // Pass secrets to their consumer; do not log them.
} catch (error) {
  if (error instanceof HTTPError && error.status === 503) {
    // Handle connect's unavailable cache without using stale data.
  } else {
    throw error;
  }
} finally {
  client.close();
}
```

Each call owns a new HTTP(S) agent with no proxy environment or connection reuse. Request options explicitly require certificate verification and the standard hostname check; a private TLS context snapshots Node's bundled roots or a validated caller-supplied PEM string at construction. Extra environment/system trust and the global agent do not alter it. There is no injected transport or TLS bypass. A timer destroys the request after the configured asynchronous network interval; an `AbortSignal` subscription uses `events.addAbortListener` and disposes on completion. Close refuses future calls without cancelling admitted ones. The client keeps endpoint, token and TLS state in JavaScript private fields, with redacted string, JSON and Node inspect output. Instrumentation, tracing, debuggers and garbage-collected plaintext remain the application's responsibility.

Literal segments use `encodeURIComponent` with the remaining RFC 3986 punctuation escaped. Response bytes are counted before allocation of the final body and fatal UTF-8 decoding. A restricted two-level grammar requires unique object keys and string values; standard `JSON.parse` decodes only individual string tokens. This avoids accepting duplicate keys through `JSON.parse`'s last-value behavior without a new dependency or general-purpose JSON parser. It does not provide streaming or zeroizing parsing. Complete maps have a null prototype; use `Object.hasOwn`, `Object.entries` or explicit keys rather than inherited methods. Fixed exported errors discard raw transport/JSON failures and cancellation reasons. Numeric HTTP status is checked before error-body consumption; malformed wire framing may instead fail in Node's HTTP parser. Full limits and semantics: [product contract](../product/machine-secrets.md#javascript-sdk-for-connect).

`mise run sdk:javascript:check` runs built-in `node:test` scenarios; root `check` includes it. Existing Biome formatting/lint covers this source and tests, using the existing mise-pinned Node toolchain. No new dependencies or package-manager install are required. Fixtures use local HTTP/TLS servers, including the explicitly test-only PEM material shared with Python tests; they do not prove a deployed connect service or native Windows runtime. Node contracts: [request/agent and HTTP framing](https://nodejs.org/docs/latest-v24.x/api/http.html), [verified TLS contexts](https://nodejs.org/api/tls.html), [abort listener disposal](https://nodejs.org/api/events.html#eventsaddabortlistenersignal-listener).

### Browser entry point

Serve the complete `sdk/javascript` directory as JavaScript modules under the application's own origin and import `browser.mjs` explicitly. Its import graph contains only browser modules plus the shared fixed errors and response grammar; it never loads Node's HTTP, crypto, TLS, Buffer or inspection APIs. Node users keep importing `index.mjs`. No npm dependency or bundler is required for either entry point.

```javascript
import { Client } from "/vendor/rs-pass/browser.mjs";

// Obtain a deliberately scoped connect client token through the application's
// trusted flow, without embedding a shared server credential in page source.
const client = new Client(location.origin, token);
try {
  const value = await client.read(vaultID, itemID, "password", {
    signal: AbortSignal.timeout(5000),
  });
  // Pass value to its intended consumer; never log or persist it in browser storage.
} finally {
  client.close();
}
```

The trusted reverse proxy routes `/v1/secrets/` on this same origin to connect; the application's other paths serve its UI and module files. HTTPS termination, normal browser certificate trust and connect client-token configuration remain deployment responsibilities. No CORS headers or server route change is added. The browser constructor compares the endpoint with the actual `Window.origin`, refusing opaque sandboxed frames even when `Location.origin` still names the URL's host; it also refuses foreign origins, workers, a `ca` option and injected transports. Fetch uses same-origin mode, omitted ambient credentials, error-on-redirect, no-store and no-referrer. Redirects expose no HTTP status; browser transport, CSP and framing failures use fixed `TransportError`s. The browser can manage proxies, connections and retries internally; this is not Node's isolated single-attempt transport.

A request-owned AbortController drives the timer and cleanup. Native `AbortSignal.any` joins a caller signal, so another listener's `stopImmediatePropagation()` cannot suppress dependent cancellation. The caller's reason never enters returned errors. The stream reader counts bytes before final assembly, rejects nonidentity encoding and checks any visible decimal length; error paths cancel the reader and abort Fetch without awaiting remote cleanup. The shared strict parser rejects duplicate decoded keys, invalid UTF-8, BOM, lone surrogates and unexpected structure. Browser decompression/buffering happens below this byte limit. Timers require a scheduled responsive window and can be throttled in the background. Full contract and page/service-worker trust limits: [browser reads](../product/machine-secrets.md#browser-reads-through-same-origin-connect).

`mise run sdk:javascript:browser:check` uses the existing `ui/e2e` Playwright dependency and its Chromium install, with a separate `connect-sdk/config.ts`, dynamic loopback fixtures and no UI build, desktop mock backend or connect deployment. Like the other browser E2E tasks, it runs separately from root `check`; Biome in `check` still covers the modules and tests. It validates actual browser Fetch behavior rather than substituting Node Fetch. No new language dependency is added. Fetch policy: [WHATWG Fetch](https://fetch.spec.whatwg.org/); controlling workers: [Service Workers](https://www.w3.org/TR/service-workers/).

## Access audit

- The server records each log read by any member device (`GET …/devices/{d}/log`): vault, fetching device id and member user id (from its certificate), time, client IP, read device and seq range, and the item ids of the records in the served frames (plaintext UUIDs inside frame bodies; titles stay encrypted). Table `audit`, kept `audit_days` (default 90), at most `audit_max_rows` per vault (default 100 000, oldest dropped).
- `GET /v1/vaults/{vault}/audit?after=<ms>&limit=<n>` → CBOR list, only for sessions of a device whose member is an owner (roster; without membership entries, any device of the creator); `403` otherwise. `limit` default 500, capped at 5000.
- A read that serves no frames is not recorded; one whose entry cannot be stored fails (`500`). Item ids are distinct per entry; they come from `frames.item_id`, written at push where each frame is decoded for verification (frames stored before that column, migration 0004, are decoded at read). `at_ms` strictly increases per vault (bumped by 1 ms on a collision), so paging by the last `at_ms` misses nothing. Retention runs on insert, at most hourly.
- `rs-pass vault audit [--since <date>]`: resolves member names (local service account names, safety numbers) and item titles locally; the server never sees titles.

## Secrets Store CSI provider

Build the Linux provider with `mise run integration:csi:build`. Set `GOARCH=amd64` or `GOARCH=arm64` if the node architecture differs from the build host. The container build uses `integrations/csi/Dockerfile` with the repository root as context. Set the image, connect origin and shared provider socket directory in [the DaemonSet](../../integrations/csi/daemonset.yaml). Configure the upstream driver and its provider directory first. The provider listens on a root-owned Unix socket, uses system CA roots, and accepts cluster-network plaintext only with `-allow-http`.

Keep the connect client token in a Secret in the same namespace as the Pod. Restrict the token to the vaults that workload may read. The Pod volume references the class by name.

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: { name: db, namespace: app }
spec:
  provider: rs-pass
  parameters:
    objects: |
      [{"path":"db-password","vault":"<vault UUID>","item":"<item UUID>","field":"password"}]
```

```yaml
volumes:
  - name: db-secrets
    csi:
      driver: secrets-store.csi.k8s.io
      readOnly: true
      volumeAttributes: { secretProviderClass: db }
      nodePublishSecretRef: { name: rs-pass-client } # Secret data key: token
```

Mount the volume read-only in containers that need it. File names are case-insensitively unique ASCII basenames of at most 128 characters. Start with a letter, digit or underscore. Dots and hyphens are also allowed after the first character. The provider returns at most 128 files and 1 MiB of values. An opaque HMAC version per filename detects changed content during driver republish. Enable the driver's rotation option if existing mounts need refresh, and have applications reopen files after refresh. `mise run integration:csi:check` exercises the upstream Go gRPC client over a Unix socket against local HTTP responses shaped like the Connect API. [CSI provider protocol](https://secrets-store-csi-driver.sigs.k8s.io/providers).

## Native External Secrets Operator provider

`mise run integration:eso:build` prepares pinned ESO v2.0.1 source in `target/eso-rspass`, adds the provider module, API discriminator and registration, regenerates CRDs, and builds the controller with the `rspass` tag. Use the generated SecretStore and ClusterSecretStore CRDs under `config/crds/bases` from the same output. The source uses the Go connect SDK from this checkout. Upstream packaging and submission remain deferred.

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: { name: rs-pass, namespace: app }
spec:
  provider:
    rsPass:
      endpoint: https://connect.internal.example
      tokenSecretRef: { name: rs-pass-client, key: token }
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: { name: db, namespace: app }
spec:
  refreshInterval: 5m
  secretStoreRef: { name: rs-pass, kind: SecretStore }
  target: { name: db }
  data:
    - secretKey: password
      remoteRef: { key: "<vault UUID>/<item UUID>", property: password }
```

For all fields, use `dataFrom[].extract.key` with the same `<vault>/<item>` and no property. Percent-encode slash and percent characters in item titles. Cluster stores must specify the token Secret namespace. Use an ESO namespace allow-list for any shared store. Optional `caBundle` holds the base64-encoded private CA PEM, and `allowHTTP: true` opts into plaintext for a trusted network. The provider reports connect's 404 as ESO's missing-secret result. Authorization and transport failures remain errors during reconciliation. `find`, historical versions, metadata, and push are unsupported. `mise run integration:eso:check` tests registration, namespace restrictions, exact values and refresh using ESO's fake Kubernetes client and local HTTP. [ESO v2.0.1 provider contract](https://github.com/external-secrets/external-secrets/blob/v2.0.1/apis/externalsecrets/v1/provider.go).

## Direct relay SDKs

On Linux or macOS, run `mise run sdk:go:direct:build` to generate the native library and matching C header in `target/go-direct`. Import `github.com/iishabakaev/rs-pass/sdk/go/direct`, enable cgo and build with `-tags rspass_direct`. Add the artifact directory to `CGO_CFLAGS` as an include path and to `CGO_LDFLAGS` as a library path, link `-lrs_pass_service_ffi` and make the library available to the runtime loader. Read using `direct.New(token)`, `client.Vaults()`, `client.Read(vault, item, field)` and `defer client.Close()`. Go and Python share the native reader, encrypted caches and relay timeouts. Go reads are synchronous and serialized.

Run `mise run build:server:web` to generate `target/web-vault/web_vault.js` and `web_vault_bg.wasm`. Import the bindings module and await its default initializer before passing the module to `new DirectClient(token, bindings)` from `sdk/javascript/direct.mjs`. In Node, pass `{ module_or_path: wasmBytes }` from the local WASM file to the initializer. Use `client.vaults()`, `await client.read(vault, item, field, { signal })` and `client.close()`. JS keeps each decoded snapshot only for the duration of the read. The client uses the token's HTTPS URL, or HTTP for a loopback relay, with redirects and ambient credentials disabled. It sets a two-minute read deadline and checks that the signed join file remains unchanged through the read.

Node sends relay requests with a private HTTPS agent restricted to the [hybrid group](post-quantum.md#transport-policy). Browser fetch leaves group selection to the browser. The relay endpoint must enforce the same policy.

Both SDKs verify the service token's signed device certificate and vault genesis pin. The WASM client signs the device challenge, verifies heads, frames and checkpoints using the browser vault's Rust reader, and releases a scalar only after verification. The native client applies the same vault rules through the Rust sync client. A relay can still withhold a newer signed state or deny service. `mise run sdk:machine:check` builds the SDKs and runs their public entry points against a temporary SQLite relay provisioned through the CLI.

## Scheduled rotation

Allocate a private state directory for one tenant, item, field and adapter configuration. Give the job a dedicated editor or owner token. Supply a positive monotonic `--operation` value from the scheduler, such as the intended firing time as an epoch second. Preserve that value and state directory across retries. A service token has one device log and supports one writer. Keep other writers away from this target credential during rotation.

```sh
rs-pass service rotate --token-file /run/credentials/rs-pass \
  --vault-id <vault-uuid> --item <item-uuid> --field password \
  --state-dir /var/lib/rs-pass-rotation/db --operation "$scheduled_epoch_seconds" \
  -- /usr/bin/python3 /opt/rs-pass/integrations/rotation/rotate.py postgres \
  --psql /usr/bin/psql --host db.internal.example --database app --user app_login
```

For an API credential, use `--field key` or `--field secret` and select the adapter's `api https://api.internal.example/credential` subcommand. Its HTTPS endpoint must return 204 from GET for the valid bearer credential and 401 for an invalid one. PUT must authorize the current bearer credential and atomically accept `{"replacement": "...", "operation": 123}`. The PostgreSQL adapter uses TCP with TLS hostname verification and channel binding, reads passwords through the client's stdin, changes the connected role with `psql \password`, and verifies both old and new credentials. Each adapter accepts an optional `--ca` for a private trust root.

A custom adapter receives one stdin JSON object with `operation`, `current`, and `replacement`. It runs directly with a minimal environment for at most 60 seconds and produces no CLI output. Return success only if the proposed credential works and the recorded current credential is obsolete. On retry first verify whether the proposal took effect. Pin and protect the executable, arguments, target and state directory as part of the job.

Before invoking the adapter, the CLI verifies write access and atomically seals the current and replacement values to the service account with the existing HPKE data-key wrap and committing AEAD. The authenticated recovery record binds the vault, item, field and adapter configuration. A local lock prevents concurrent use of that directory. After target success, the CLI checks the latest vault state again, updates the field through the normal vault write path and confirms the saved value by reopening from the relay. The completed watermark retains the operation ID without credentials. A concurrent edit, lost grant or failed sync leaves encrypted recovery state for a retry. Preserve the original token until a pending operation completes. These are two systems with independent commits, so consumers may need to retry reads until the vault catches up.

`mise run sdk:machine:check` runs the CLI against a loopback API target that loses its commit response and verifies recovery. `mise run integration:rotation:postgres-check` verifies the production adapter against a cached PostgreSQL 18.6 image with no container network or published port. The PostgreSQL check uses explicit loopback mode. [PostgreSQL psql password command](https://www.postgresql.org/docs/current/app-psql.html) · [PostgreSQL server identity verification](https://www.postgresql.org/docs/current/preventing-server-spoofing.html).

## GitHub Action

`.github/actions/connect-exec/action.yml` runs the unbundled ESM entry point with GitHub's `node24` action runtime. The complete repository checkout supplies its sibling modules and `sdk/javascript`; there are no toolkit, npm or other third-party dependencies. The source remains MPL-2.0 under the root license. Linux/macOS/Windows and action-runtime Node 24.22+ are enforced before I/O; installing a workflow Node toolchain does not change the JavaScript action's runner-managed Node binary. Use a runner whose bundled action runtime meets that version, and pin the action to a reviewed commit. No published release or hosted run has been validated by local tests.

Example for a reviewed local rs-pass checkout at `vendor/rs-pass` in the workspace:

```yaml
- name: Deploy with connect credentials
  uses: ./vendor/rs-pass/.github/actions/connect-exec
  with:
    endpoint: https://connect.internal.example
    token: ${{ secrets.RS_PASS_CONNECT_TOKEN }}
    bindings: >-
      [["DB_PASSWORD", "<vault-uuid>", "<item-uuid>", "password"]]
    command: '["/usr/bin/make", "deploy"]'
    request-timeout-ms: '30000'
    command-timeout-ms: '900000'
```

Obtain the complete checkout from a reviewed immutable revision before this step; the example deliberately does not pin a release that has not been published. The working directory is the caller's normal workspace directory. Use a trusted foreground executable available at the specified absolute path. No shell is added: shell metacharacters, spaces and JSON-decoded newlines in arguments stay literal. On Windows, use a fully qualified local-drive `.exe`, for example `command: '["C:\\Tools\\deploy.exe", "deploy"]'`. UNC/device paths, alternate data streams, drive/root-relative paths and batch files are refused. Node supplies standard Windows argument quoting (`windowsVerbatimArguments` stays false); the executable must accept that convention. Binding names and inherited environment keys are canonicalized to uppercase on Windows, with case-insensitive duplicate bindings refused before reads and explicit bindings replacing inherited spellings. Remaining inherited duplicates use Node's lexicographic-first selection. Timeout/AbortSignal cancellation uses immediate direct-process termination on Windows and waits for `close`; Unix retains SIGTERM, one second, SIGKILL and wait. The entry point handles console SIGBREAK on Windows as well as SIGINT/SIGTERM, but forced process termination cannot execute cleanup. To use a private trust root, supply the PEM certificate bundle through `ca`. `allow-http: 'true'` is an explicit plaintext exposure choice; verified HTTPS remains the default.

The `bindings` schema uses arrays rather than JSON object maps, so duplicate keys cannot silently replace bindings. Configuration checks every tuple and reference before constructing the SDK client or performing a read. The SDK owns token, origin, TLS, literal-segment and response validation. Reads are sequential and observe connect's cache. Only after all reads succeed does the action start its child with a sanitized copy of the inherited environment and the complete set of values. It does not modify workflow environment/output files or export values across steps. Token and secret masking use the standard GitHub workflow command with percent, CR and LF escaping, flushed before child startup. Treat the runner and child as trusted: masks are log processing, not a sandbox, and direct execution of this entry point outside a runner would print mask protocol payloads. `GITHUB_ACTIONS=true` prevents accidental use outside GitHub but is not an authentication boundary.

`mise run integration:github:check` uses Node's built-in test runner with real local HTTP fixtures and subprocesses. Windows runs the configuration, read, lifecycle and Windows-policy files; Unix additionally runs its actual signal-delivery scenarios. IPC drives AbortController cancellation in the portable lifecycle fixture because Node's programmatic kill forcibly terminates Windows processes rather than delivering console events. Cross-platform Windows-policy tests exercise path/refusal and environment-map rules without claiming native execution. Root `check` includes the task; Biome covers this action's JavaScript. Tests validate local inputs, reads, masking protocol, process environment and lifecycle. They do not run GitHub's action loader/mask processor, prove a hosted or self-hosted runner deployment, validate native Windows argument/environment handling or console delivery, or prove release behavior on every runner image. Full behavior and trust limits: [product contract](../product/machine-secrets.md#github-action-command-environment-through-connect). Protocol references: [GitHub JavaScript actions](https://docs.github.com/en/actions/tutorials/create-actions/create-a-javascript-action), [action metadata](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax), [workflow commands and masking](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands), [toolkit command escaping](https://github.com/actions/toolkit/blob/main/packages/core/src/command.ts), [Node Windows environment and subprocess contracts](https://nodejs.org/api/child_process.html#child_processspawncommand-args-options), [Node 24 signal events](https://nodejs.org/docs/latest-v24.x/api/process.html#signal-events).

## GitLab CI

`.gitlab/ci/connect-exec.yml` defines the hidden `.rs-pass-connect-exec` job for Unix sh/bash and `.rs-pass-connect-exec-windows` for Windows PowerShell Desktop/Core (`powershell`/`pwsh`). The Windows job extends the Unix job to retain its variables, overriding only `script` with PowerShell environment-variable syntax. Each single script line starts the same source Node entry point from `RS_PASS_SOURCE_DIR`; the default is the runner's `CI_PROJECT_DIR`. The caller chooses the matching hidden job and configures the runner shell; the template does not select it. The wrapper imports the existing Node SDK and GitHub action's direct-child supervisor, without loading the action's runner entry point or masking implementation. Keep the complete rs-pass checkout, including `.github/actions/connect-exec` and `sdk/javascript`. This adds no dependency, generated bundle, container image or package publication; the root MPL-2.0 license applies.

For the rs-pass repository itself, include `/.gitlab/ci/connect-exec.yml`. For another repository, commit a reviewed copy of that template as `/.gitlab/ci/rs-pass-connect-exec.yml` (preserving its license header) and supply the complete reviewed rs-pass source at `vendor/rs-pass`, pinned to an immutable commit. GitLab resolves `include:local` while creating the pipeline, before job checkout or `before_script`; a file fetched only during the job cannot supply that include. The caller provisions Node 24.22+ and a trusted Linux/macOS/Windows runner with the required executable and connect access. No runner registration, token configuration or pipeline submission happens here.

```yaml
include:
  - local: '/.gitlab/ci/rs-pass-connect-exec.yml'

deploy-with-secrets:
  extends: .rs-pass-connect-exec
  variables:
    RS_PASS_SOURCE_DIR: '$CI_PROJECT_DIR/vendor/rs-pass'
    RS_PASS_CONNECT_ENDPOINT: 'https://connect.internal.example'
    RS_PASS_CONNECT_BINDINGS:
      value: '[["DB_PASSWORD", "<vault-uuid>", "<item-uuid>", "password"]]'
      expand: false
    RS_PASS_CONNECT_COMMAND:
      value: '["/usr/bin/make", "deploy"]'
      expand: false
```

For a Windows runner configured with `powershell` or `pwsh`, use `extends: .rs-pass-connect-exec-windows`, select its runner tags, and supply Windows paths. For example, the same job can set `RS_PASS_SOURCE_DIR: 'C:\work\vendor\rs-pass'` and `RS_PASS_CONNECT_COMMAND: {value: '["C:\\Tools\\deploy.exe", "deploy"]', expand: false}`. Quoting the PowerShell source path preserves spaces. The target must be a fully qualified local-drive `.exe`; UNC/device paths, alternate data streams, drive/root-relative paths, batch files and extensionless commands are refused before reads. Node supplies standard Windows argument quoting, without `windowsVerbatimArguments` or an implicit shell. Binding and inherited environment names become uppercase; case-insensitive duplicate bindings fail, explicit bindings replace inherited spellings, and inherited duplicates retain the first lexicographic spelling. All `RS_PASS_` / `INPUT_` names remain scrubbed without case; inherited `CI_` / `GITLAB_CI` remain available but cannot be bound. Unix case behavior remains unchanged.

Set `RS_PASS_CONNECT_TOKEN` separately as a protected, masked **variable-type** CI/CD variable with expansion disabled. It contains a connect client token, not a service-account token or a file path. A private CA uses PEM text in `RS_PASS_CONNECT_CA`, also with expansion disabled. All settings and limits: [product contract](../product/machine-secrets.md#gitlab-ci-command-environment-through-connect). Avoid overriding the inherited `script`: job inheritance merges keys, not script arrays. Additional script commands and `after_script` receive no fetched values. The child runs in the job's current directory and can still use inherited GitLab facilities; review its code, logging, artifacts and caches.

The wrapper emits no secret-bearing workflow protocol and registers no dynamic masks. Fetched values can appear in logs if the trusted child prints them. Debug trace/service logging is refused when its environment value is anything other than absent, empty or exactly `false`; a process cannot undo earlier runner logs. Source policies: [GitLab variables, protection, masking and expansion](https://docs.gitlab.com/ci/variables/), [predefined job variables](https://docs.gitlab.com/ci/variables/predefined_variables/), [include timing and local files](https://docs.gitlab.com/ci/yaml/includes/), [job inheritance](https://docs.gitlab.com/ci/yaml/#extends).

The entry point handles SIGINT/SIGTERM and Windows console SIGBREAK. The reused supervisor immediately terminates and waits for the direct Windows process on timeout/cancellation; Unix retains SIGTERM, one second, SIGKILL and wait. Node programmatic termination on Windows is not console signal delivery; forced wrapper termination, console closure, service-control events, OS shutdown, crashes and descendants remain outside the cleanup guarantee. Shell contracts: [GitLab Runner shells and PowerShell environment syntax](https://docs.gitlab.com/runner/shells/); process contracts: [Node subprocesses](https://nodejs.org/docs/latest-v24.x/api/child_process.html) and [signal events](https://nodejs.org/docs/latest-v24.x/api/process.html#signal-events).

`mise run integration:gitlab:check` uses built-in `node:test`, local HTTP servers and actual subprocesses. Root `check` includes it; Biome covers this source. Windows runs configuration, reads, portable lifecycle and Windows-policy files; Unix additionally runs actual SIGINT/SIGTERM entry-point scenarios. IPC drives AbortController in the portable fixture because programmatic Windows termination cannot exercise console handling. Tests validate inputs before reads, literal requests/arguments, environment isolation, output redaction and direct-child lifecycle. Policy probes can run on any host and do not prove native Windows execution. They do not validate GitLab's YAML compiler, protected-variable access, actual runner signal forwarding, deployed TLS, Windows argument/environment handling or console Ctrl+C/Ctrl+Break. Keep the separate [release checks](release-validation.md) open until those run on real Linux/macOS/Windows runners.

### GitLab CI/CD component

`templates/connect-exec.yml` exposes the same jobs as a source component. On a GitLab instance containing the rs-pass project, replace the namespace and commit placeholder below with that project's path and reviewed full commit SHA. GitLab resolves the nested template at the component revision. The runner also needs a complete rs-pass checkout at that same revision and Node 24.22+. The required `source-directory` identifies its absolute runner path. [GitLab components](https://docs.gitlab.com/ci/components/) and [nested local includes](https://docs.gitlab.com/ci/yaml/#includelocal).

```yaml
include:
  - component: '$CI_SERVER_FQDN/example/rs-pass/connect-exec@<full-commit-sha>'
    inputs:
      source-directory: '$CI_PROJECT_DIR/vendor/rs-pass'
      job-name: deploy-with-secrets
      stage: deploy
      shell: posix

deploy-with-secrets:
  tags: [trusted-linux]
  variables:
    RS_PASS_CONNECT_ENDPOINT: 'https://connect.internal.example'
    RS_PASS_CONNECT_BINDINGS:
      value: '[["DB_PASSWORD", "<vault-uuid>", "<item-uuid>", "password"]]'
      expand: false
    RS_PASS_CONNECT_COMMAND:
      value: '["/usr/bin/make", "deploy"]'
      expand: false
```

The defaults are job `rs-pass-connect-exec`, stage `test` and shell `posix` for Linux/macOS sh/bash. Set `shell: windows` for PowerShell Desktop/Core, select the corresponding runner tags and use the Windows paths above. Supply the protected, masked token through the GitLab variable settings. Multiple uses in one pipeline need distinct job names. The component can be referenced by commit before Catalog publication. Publication and validation on real runners remain open.
