# Machine secrets

Replacement for OpenBao / HashiCorp Vault KV: static secrets for services, CI, Kubernetes. Server stays zero-knowledge; machines decrypt themselves.

Out of scope (need server holding plaintext keys): dynamic secrets, PKI, transit, server-side auth methods (Kubernetes, cloud IAM, OIDC) releasing secrets. Keep OpenBao for those (`dev-secrets.md` integration).

## Service accounts

- Non-human member of shared vaults (`sharing.md`), any role; write role allows rotation jobs.
- Key exported once as token; created, rotated, revoked by vault owner. Server login same as devices (`docs/tech/crypto.md`).
- One token addresses a single relay. An owner can add the account to other vaults attached to that relay. The app checks the attachment before granting membership. Each vault controls its own role.
- The creation name is a public device-certificate label, visible to the sync server and vault members; avoid confidential names. Local aliases used when adding it to another vault are not synced ([implementation](../tech/machine-secrets.md#service-account)).
- CLI: `rs-pass vault service-account create|list|remove|add` ([cli.md](cli.md)). Desktop: Settings → Vaults → Sharing (owners, server-synced vault): "Service accounts" lists them (name, role, removed); "New service account…" (name, role, more vaults that get the same token, master password) shows the token once with a copy button, a warning and "I stored the token"; "Add existing…" pastes a token from another vault and shows the new token listing both; removing takes the master password and rotates the vault keys ([desktop.md](desktop.md) § Sharing).
- Server operators can view registered service accounts and apply [vault-owner approvals](server.md#owner-approved-changes) for grants, role changes and removal.

Service accounts also decrypt encrypted repository files as public-key recipients, including offline CI execution: [dev-secrets.md](dev-secrets.md#service-account-files).

## Reads and access auditing

Relay reads follow the [native sync TLS policy](server.md#tls). For Connect, supply `--tls-cert` and `--tls-key` (PEM) together. Only loopback can listen without them. Upgrade the listener and any terminating proxies before switching clients. Go, Node and Python Connect SDKs require TLS 1.3 with `X25519MLKEM768` for HTTPS. Python and Node need a TLS library with this group, such as OpenSSL 3.5. Unsupported configurations fail before sending credentials. An explicit HTTP opt-in still exposes tokens and secrets. Browser clients rely on the terminating listener to enforce hybrid TLS.

- A service account fetches records from server and decrypts locally (`rs-pass service read` for one or several fields, `rs-pass service exec-env` to run a command with fields as environment variables, `connect`). Works with any server mode, self-hosted included.
- The `connect` CLI subcommand also runs as a container. It holds a service account token, decrypts values and serves them to cluster clients. On a refresh that detects revoked access or a mismatched vault, reads of that vault return HTTP 503 until access succeeds again. Other authorized vaults remain readable. A temporary network outage can leave previously synced values available. Each cache has its own temporary subdirectory under the configured state root.
- The ESO webhook syncs items from `connect` into Kubernetes Secrets. See [Kubernetes](#kubernetes) for the CSI and native ESO source.
- The server records device-log reads that serve frames, for service accounts and other member devices: reader identity, opaque item IDs in those frames, time and source IP. Empty pulls, local cache reads and individual field or `connect` requests do not each produce an audit event. Vault owners see it with names and titles resolved locally (CLI `vault audit`; desktop Sharing → "Access log…": period of 24 h / 7 / 30 days, reader filter, search over reader, IP and titles, newest first, CSV export of the same columns without secrets, cells defused against spreadsheet formulas); the server never sees item titles.

## Host agent

`rs-pass agent --token-file /run/credentials/rs-pass --field PASSWORD=rs-pass://<vault>/<item>/password --output-dir /run/my-app/rs-pass --refresh 60` runs in the foreground on Unix or Windows. It needs no local vault or unlock session. The token comes from `--token-file` (a regular file, optionally through a symlink), else `RS_PASS_SERVICE_TOKEN`, is limited to 64 KiB and is read again on every refresh; never pass its value in an argument. Windows requires a filesystem with persistent ACL support; unsupported output volumes are refused before credentials are read.

- Each `--field NAME=REFERENCE` becomes one JSON string property in `secrets.json` inside a newly created private output directory (0700 on Unix; a protected Windows DACL grants access only to the current process user SID). The parent directory must exist; the output directory must not exist, including as a symlink. There are 1–64 unique ASCII names (`[A-Za-z_][A-Za-z0-9_]{0,127}`); references are at most 4096 UTF-8 bytes and use the same token-scoped lookup as `service read`. Prefer full vault and item UUIDs for stable identity. Every field must resolve before publication. Values, tokens and references are never printed; stdout stays empty.
- Initial rendering happens immediately, then after each `--refresh` seconds (default 60, range 1–86400). Every cycle uses fresh throwaway encrypted caches and pulls each referenced vault once, so it checks current server membership and does not serve a stale cached value after a failed refresh. A full pull per cycle can be expensive for large histories. This is polling, not a server push subscription; a change or removal takes effect at the next cycle, after network time.
- The snapshot file is 0600 on Unix. On Windows, the directory and every staged file receive a protected, noninherited current-user-only DACL at creation; the owner, complete DACL and persistent ACL support are checked before plaintext is written. Administrators and privileged system access remain outside this protection. An atomic rename publishes a complete snapshot; readers must reopen the path to see updates. An unchanged snapshot is not rewritten. Windows readers must permit delete sharing for replacement and cleanup; a reader that prevents a required replacement or removal makes that operation fail. The agent holds the Windows output directory against rename while running. Combined field values and the encoded JSON are each limited to 16 MiB. No shell, child command, environment mutation or plaintext stdout is involved. Stderr reports only `agent: ready` after the first snapshot and `agent: updated` after a changed snapshot.
- A credential, sync, reference, size or write failure ends the process with an error and removes its output directory, including the previous snapshot. SIGINT/SIGTERM on Unix and console Ctrl+C/Ctrl+Break on Windows also remove it. Windows service-control integration, console closure and OS shutdown are outside the cleanup guarantee. A supervisor may restart the agent; do not configure a restart to reuse stale output after a crash. Cleanup is best effort if permissions or OS failures prevent removal. SIGKILL, power loss and crashes can leave plaintext behind: use a private runtime directory, preferably memory-backed, and arrange cleanup before restart. Existing open file descriptors, application copies and previously fetched values cannot be revoked by deleting the file. Plaintext is accessible to the same OS user while rendered. Server revocation and file deletion do not rotate credentials at their target.

Instead of `--field`, use `--secrets-file app.rs-pass.yaml` to decrypt a [repository secret file](dev-secrets.md#service-account-files) explicitly addressed to the service account's public key. Format follows the source name, or `--format json|yaml|toml|env|ini|binary`; the output is `secrets.json`, `secrets.yaml`, `secrets.toml`, `secrets.env`, `secrets.ini` or `secrets.bin`. The file must be regular (a symlink to a regular file is allowed), at most 16 MiB; stdin is refused. Each cycle rereads it, verifies integrity and decrypts before replacing the previous snapshot. The decrypted output must also fit 16 MiB. The source is never modified. File and reference names, parse details and plaintext never enter agent errors.

Inline file values work offline; vault membership alone does not allow opening a vault-only file. References stay literal unless `--resolve` is set. With `--resolve`, each cycle uses the same fresh reader as named fields, at most 4096 reference lookups, 4096 bytes per reference and 16 MiB of cumulative resolved UTF-8 values before copying them into the document. A missing or ambiguous reference, unavailable server or membership removal fails the entire cycle and removes the old output. References are resolved one level only. The existing file parsers and serializer retain their normal memory-handling limits; the output limit is checked before publication.

Removing server membership cannot revoke offline inline-file access: remove the account from the file's recipients, rotate its file key and rotate the actual target credentials where needed. `--format` and `--resolve` require `--secrets-file`; file input and `--field` cannot be combined.

Add `--template app.conf.tmpl` to named `--field` bindings to publish `secrets.txt` instead of JSON. Each `{{NAME}}` inserts the exact UTF-8 value of that binding. Names are case-sensitive; spaces, expressions, filters, includes and unknown names are refused. `{{{{` writes a literal `{{`; other text, including standalone `}}`, stays unchanged. Inserted values are never scanned again, escaped or evaluated. The caller must choose a template and credential encoding appropriate for the consuming application; a quote or newline in a value can change the resulting configuration. The agent never executes or validates that configuration.

The template must be a regular UTF-8 file, optionally through a symlink, at most 16 MiB; stdin is refused. Each cycle rereads and validates the complete template before credentials or server reads, then resolves every declared field, including unused bindings. Combined values and final rendered bytes must each fit 16 MiB, including repeated placeholders. The template is not modified. Invalid UTF-8, an unclosed or invalid placeholder, an unavailable input, failed reference or exceeded limit stops the agent and removes the previous snapshot. Errors omit template text, names, paths and values. Publication, refresh, signal handling and crash-cleanup limits are the same as above. `--template` requires `--field` and conflicts with `--secrets-file`, `--format` and `--resolve`.

### Environment delivery

`rs-pass agent --token-file /run/credentials/rs-pass --env PASSWORD=rs-pass://<vault>/<item>/password --refresh 60 -- /absolute/path/to/app --literal-argument` supervises one direct child on Unix or Windows, without creating a plaintext snapshot or output directory. `--env` uses the same binding names, reference rules, fresh token, fresh reader and 16 MiB combined-value limit as named fields. It requires a command after `--` and conflicts with all file-delivery options. A binding named `RS_PASS_SERVICE_TOKEN` is refused before credentials or child startup. On Windows, binding names and the reserved token name are compared without ASCII case; names that differ only in case are refused. Windows requires an explicit `.exe` executable name, with or without a path; batch files and extensionless commands are refused before credentials are read. Arguments use the normal Rust/Windows executable argument convention; choose an executable that accepts it. A NUL in any resolved value fails the complete cycle before startup or replacement; the OS may impose a smaller environment/argument size limit.

The child starts only after every field resolves. It inherits the agent's environment except `RS_PASS_SERVICE_TOKEN`; explicit bindings replace inherited variables. Arguments are passed literally, without an implicit shell or placeholder expansion. Standard input, output and error are inherited: the child can print or copy its credentials. The agent's own status/error messages contain no values, references or command text. Executable lookup and inherited variables keep their normal OS meaning; choose a trusted executable and environment. Token-file permissions remain the caller's responsibility: removing the token variable does not prevent a child running as the same OS user from reading that file.

Each refresh validates current credentials and membership even when values are unchanged. Unchanged values keep the running child. When any value changes, the agent first resolves and validates the whole replacement, then stops and waits for the old direct child before starting its replacement. Unix sends SIGTERM, waits up to one second, then kills if necessary. Windows terminates the direct process immediately; there is no graceful-shutdown interval. An old process environment cannot be updated in place. During a network read, the existing child continues with its previous environment; polling and network latency bound how soon changes are observed.

A refresh or startup failure terminates the direct child and ends the agent with an error. SIGINT/SIGTERM on Unix and Ctrl+C/Ctrl+Break in a Windows console use the same child shutdown and exit successfully. Windows Service Control Manager integration is not provided; run in the foreground under a supervisor. Console closure, OS shutdown and forced agent termination do not guarantee child cleanup. If the child exits on its own, the agent stops, preserving a numeric exit code; signal termination is an operational error. There is no automatic restart of an exited child. Only the direct child is supervised: launch the application in foreground mode. Descendants, detached processes, copied credentials and open connections are not revoked, and SIGKILL/crashes can leave the child running. A service supervisor must manage the whole process tree for those cases. Secret values retained by the agent are zeroized on drop; process-builder and OS environment copies retain their normal memory-handling limits.

## Kubernetes

The ESO webhook, native ESO provider, and Secrets Store CSI provider read from `connect`. Both native providers use scoped connect client tokens and read the current connect cache. [Connect API and errors](../tech/machine-secrets.md#connect).

The Linux CSI provider returns files to the driver's mount and refresh calls. Put the token in the workload namespace and pass it as `nodePublishSecretRef`. The provider fixes the connect endpoint at deployment. A rejected request returns no files. [CSI configuration](../tech/machine-secrets.md#secrets-store-csi-provider).

The native ESO source adds `spec.provider.rsPass` to ESO. It reads an exact field with `data[].remoteRef` and an item map with `dataFrom[].extract`. It supports namespaced and cluster stores with ESO's token Secret namespace rules. Build an ESO controller with the source integration before using this store type. The webhook below works with stock ESO. [Native ESO configuration](../tech/machine-secrets.md#native-external-secrets-operator-provider).

### ESO webhook

Secret `rs-pass-connect`: key `token` = service account token (`vault service-account create`), key `clients` = client tokens, one per line `<token> [<vault id prefix>,...]`. The image reads `/run/secrets/rs-pass/token` and `/run/secrets/rs-pass/clients`.

Mount a TLS Secret `rs-pass-connect-tls` with a chain trusted by the controller for `rs-pass-connect.rs-pass.svc`. The kubelet probe and the controller must support the hybrid group. Restrict pod network access even with TLS.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: rs-pass-connect, namespace: rs-pass }
spec:
  replicas: 2                      # read-only replicas are fine
  selector: { matchLabels: { app: rs-pass-connect } }
  template:
    metadata: { labels: { app: rs-pass-connect } }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: connect
          image: rs-pass-connect:<version>
          ports: [{ containerPort: 8181 }]
          readinessProbe: { httpGet: { scheme: HTTPS, path: /healthz, port: 8181 } }
          securityContext: { readOnlyRootFilesystem: true, allowPrivilegeEscalation: false }
          volumeMounts:
            - { name: tokens, mountPath: /run/secrets/rs-pass, readOnly: true }
            - { name: tls, mountPath: /run/secrets/tls, readOnly: true }
            - { name: state, mountPath: /tmp }                           # vault caches
      volumes:
        - { name: tokens, secret: { secretName: rs-pass-connect } }
        - { name: tls, secret: { secretName: rs-pass-connect-tls } }
        - { name: state, emptyDir: { medium: Memory } }
---
apiVersion: v1
kind: Service
metadata: { name: rs-pass-connect, namespace: rs-pass }
spec:
  selector: { app: rs-pass-connect }
  ports: [{ port: 8181 }]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: rs-pass-connect, namespace: rs-pass }
spec:
  podSelector: { matchLabels: { app: rs-pass-connect } }
  policyTypes: [Ingress]
  ingress:
    - from: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: external-secrets } } }]
      ports: [{ port: 8181 }]
```

ESO store and secret, per app namespace; `rs-pass-client` holds one client token (key `token`):

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: { name: rs-pass, namespace: app }
spec:
  provider:
    webhook:
      url: "https://rs-pass-connect.rs-pass.svc:8181/v1/secrets/{{ .remoteRef.key }}"
      headers:
        Authorization: "Bearer {{ print .auth.token }}"
      result: { jsonPath: "$.value" }
      secrets:
        - name: auth
          secretRef: { name: rs-pass-client, key: token }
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
      remoteRef: { key: 3f2a9c1e/Postgres/password }   # <vault id prefix>/<item id or title>/<field>
```

Titles with `/` or spaces in `key`: percent-encode (`%2F`, `%20`) or use the item id.

## Go SDK for connect

The source module in `sdk/go` reads the `connect` API from Go services using a **connect client token** with its vault allow-list. `connect` holds the service account and decrypts locally. Service-account reads use the [direct relay SDK](#direct-relay-sdks).

`New(endpoint, token, Options{})` creates a reusable concurrent client. `Read(ctx, vault, item, field)` returns one exact string; `Fields(ctx, vault, item)` returns the complete string map. Pass literal identifiers, titles and field names, not pre-encoded URL segments: the SDK percent-encodes each segment once. Lookup, membership, ambiguity and freshness follow [connect](../tech/machine-secrets.md#connect); prefer full UUIDs for stable identity. Empty values and whitespace are preserved. Every call makes a request; the SDK keeps no value cache, performs no application-level retry and returns no partial result on failure. The Go HTTP transport retains its standard retry behavior for failed idempotent reads.

The endpoint is an HTTPS origin, without credentials, query, fragment or path. TLS certificates are verified using system roots, or a caller-supplied CA pool. There is no certificate-verification bypass. Plain HTTP requires explicit `Options{AllowHTTP: true}` for a trusted local or cluster network; it exposes tokens and values to that network. Redirects are refused, including redirects on the same host; environment proxies and `.netrc` credentials are not used. The default whole-request timeout is 30 seconds; a positive `Options.Timeout` overrides it, and context cancellation/deadlines apply to headers and body. `Close` releases idle connections and disables future reads; callers must cancel already running requests separately.

Requests require nonempty valid UTF-8 segments, no control characters or standalone `.` / `..`, and at most 4096 combined UTF-8 bytes. Client tokens are 16–65536 printable ASCII bytes without whitespace. Responses must be a single JSON object with exactly `value` (a string) or `fields` (an object of strings), without duplicate keys, trailing data or non-UTF-8 bytes. An encoded response is limited to 16 MiB, including JSON escaping; a larger connect result cannot be read through this SDK. HTTP 401, 403, 404 and 503 remain distinguishable by status, as do other non-200 responses. Cancellation and timeout are distinguishable from transport, size and response-format errors. Errors and formatted clients omit endpoint, token, references, response bodies and values; the SDK emits no logs. Go strings, JSON and HTTP buffers are garbage collected and cannot promise zeroization. Applications must keep returned values out of logs and protect their own copies.

The module is distributed as source in the repository under MPL-2.0; no public module release is claimed. Local setup, example and verification: [Go SDK](../tech/machine-secrets.md#go-sdk).

## Terraform connect data source

The source provider in `integrations/terraform` exposes `data "rspass_secret"` for one field through the existing Go connect SDK. It needs a reachable connect service and a connect client token in `RS_PASS_CONNECT_TOKEN`, not a service-account token, local vault or desktop session. Only reads are supported; Terraform cannot create, rotate or revoke credentials through this provider. Registry publication and direct relay decryption are outside this scope.

Provider configuration requires `endpoint`, an HTTPS origin. Optional `ca_pem` supplies a PEM trust bundle (at most 1 MiB), replacing system roots; there is no TLS-verification bypass. `allow_http = true` explicitly permits plaintext HTTP on a trusted network. `timeout_seconds` defaults to 30 and accepts whole seconds from 1 to 600; Terraform cancellation also cancels the request. The token is read when the provider configures, never from an HCL argument or command argument. Invalid or unknown configuration fails before network access. SDK transport, response bounds and fixed errors follow the [Go SDK contract](#go-sdk-for-connect).

The data source requires literal `vault`, `item` and `field` strings and returns a computed sensitive `value`. Prefer full UUIDs; titles, percent signs, slashes and spaces remain literal segments, encoded once by the SDK. Each read requests the current connect cache without an extra relay refresh or provider value cache. Empty strings and whitespace are preserved. Multiple data sources are separate reads, not a transaction. A failed read returns an error without publishing a value or substituting an older value; Terraform can retain an earlier state snapshot after a failed run.

**The plaintext value is stored in Terraform state and saved plans.** `sensitive` hides ordinary display; it does not encrypt state, plans, JSON output or downstream consumers. Use a protected state backend, plans and trusted Terraform execution. References also enter state. The provider emits no application logs or raw HTTP errors; Terraform/framework debug logging, debuggers and the local process environment can expose values and tokens. Go and framework memory cannot promise zeroization. This data source is not an ephemeral resource and does not prevent a consuming resource from retaining the value.

Build, local development override, example and verification: [Terraform provider](../tech/terraform.md). Source and local protocol fixtures do not establish Registry availability, deployed connect/TLS behavior or real Terraform/OpenTofu CLI installation compatibility.

## Python SDK for connect

The source package in `sdk/python` provides synchronous `rspass.Client` reads for Python 3.15+ applications. It uses a **connect client token**, never an `rsst1-` service-account token. `connect` holds the service account, decrypts and applies the token's vault allow-list. Python applications can also use a service account with the [direct relay reader](#python-sdk-for-direct-relay-reads).

`Client(endpoint, token, *, timeout=30, allow_http=False, ca_file=None)` supports `read(vault, item, field)`, `fields(vault, item)`, `close()` and a context manager. Each call makes one independent authenticated GET without a value cache, retry or redirect follow. Separate calls are not a transaction and observe connect's current cache. Pass literal identifiers or exact titles and field names, not encoded URL segments; prefer full UUIDs. Values, including empty strings and whitespace, are preserved. No partial or stale result is returned on failure.

The endpoint must be an HTTPS origin without user information, path, query or fragment. TLS uses verified system roots or a supplied PEM CA file loaded at construction; there is no verification bypass or injected transport. HTTP requires explicit `allow_http=True` on a trusted local or cluster network and exposes tokens and values there. Environment proxies and `.netrc` are not used. The timeout must be positive, finite and at most the platform's `threading.TIMEOUT_MAX`; it applies to blocking socket operations, including headers and body. It is **not** a whole-request deadline. DNS resolution and a peer that keeps making progress can take longer. There is no asynchronous cancellation API. Applications needing a hard process deadline must supervise their worker separately.

The reusable client supports concurrent reads through separate connections, closed after each request. `close()` drops its token reference and refuses future calls; already admitted reads may finish. It does not cancel running requests or erase Python strings. Client `str`/`repr` and SDK exception messages omit endpoint, token, references, response bodies and values; errors do not retain underlying transport/JSON exceptions as chained causes. Tracebacks, debuggers, introspection and application logging can expose local variables or returned secrets and remain the caller's responsibility. The SDK emits no logs and cannot guarantee zeroization of Python, TLS or HTTP allocations.

Literal segments must be nonempty valid UTF-8 without controls or standalone `.` / `..`, at most 4096 combined UTF-8 bytes. Tokens must contain 16–65536 printable ASCII bytes without whitespace. A successful response must fit 16 MiB of encoded bytes and contain exactly one JSON object with `value` (string) or `fields` (string map). Duplicate keys, nulls, wrong types, trailing data, invalid UTF-8 and escaped lone surrogates are refused. The bound precedes JSON parsing; parsing still uses ordinary Python allocations. Typed fixed-message errors distinguish configuration, references, closed clients, transport failures, socket timeouts, response size and response format. `HTTPError.status` preserves every non-200 status, including 401/403/404/503 and redirects, without reading or exposing the error body.

This MPL-2.0 package is usable directly from the checkout; no pip installation or PyPI release is provided. Setup, example and verification: [Python SDK](../tech/machine-secrets.md#python-sdk).

## Python SDK for direct relay reads

`rspass.DirectClient(service_token)` accepts an owner-issued `rsst1-` token. The application downloads encrypted records from the relay and decrypts them locally. `vaults()` returns the full vault UUIDs recorded in the token. `read(vault, item, field)` checks current membership and verifies the signed records on every call. It returns one stored scalar of at most 16 MiB. Supply a full item UUID or an exact, unique active title. Pass literal names, including spaces, slashes and percent signs. One-time-code seeds and attachments are excluded.

A failed sync or revoked membership raises `DirectError`. Unavailable or ambiguous fields raise `ReferenceError`. Concurrent calls on a client are serialized. Use a context manager or call `close()` to release keys and delete the temporary encrypted vault files. Applications own any Python strings they receive. Build the optional native reader for the host before constructing a client. [Setup and example](../tech/machine-secrets.md#python-direct-reader).

## Ansible connect lookup

The source lookup `rs_pass_connect` reads one field on the Ansible controller through the [Python SDK](#python-sdk-for-connect). Pass the vault, item and field as three literal strings. `lookup` returns the string, including empty values and whitespace. `query` returns a one-element list. Each evaluation reads connect's current cache. Reads are independent and a failed read raises an Ansible error with the SDK's fixed diagnostic.

Set `RS_PASS_CONNECT_ENDPOINT` and `RS_PASS_CONNECT_TOKEN` in the controller process environment. Use a connect client token supplied by the controller's secret store. Set `RS_PASS_CONNECT_CA_FILE` for a private PEM CA. Only `RS_PASS_CONNECT_ALLOW_HTTP=true` permits plaintext HTTP. The SDK's 30-second socket-operation timeout applies. Configuration and credentials are read only on the controller. Tasks that consume the returned plaintext need `no_log: true`. Keep values out of fact caches, debug tasks and callback or destination logs.

Controller setup, a playbook example and local verification: [Ansible lookup](../tech/machine-secrets.md#ansible-lookup).

## JavaScript SDK for connect

The dependency-free ESM source in `sdk/javascript` provides asynchronous connect reads for Node.js 24.22+. It uses a **connect client token**, never an `rsst1-` service-account token. Connect holds the service account, decrypts and enforces the client token's vault allow-list. For service-account reads use the [direct relay SDK](#direct-relay-sdks).

`new Client(endpoint, token, {timeoutMs: 30000, allowHTTP: false, ca: undefined})` supports `await read(vault, item, field, {signal})`, `await fields(vault, item, {signal})` and synchronous idempotent `close()`. Each call owns a separate connection and makes one authenticated GET, with no retry, redirect follow or value cache. Calls are independent, not a transaction, and observe connect's current cache. Pass literal identifiers, exact titles and field names; each segment is percent-encoded once. Prefer full UUIDs. Empty strings and whitespace are preserved; failures return no partial or stale result. Complete-item results are string maps with a null prototype, so names such as `__proto__` remain ordinary own keys.

The endpoint must be an HTTPS origin without credentials, path (including a trailing slash), query or fragment. TLS always verifies certificates and hostnames. Trust uses Node's bundled CA roots, or an explicitly supplied PEM CA bundle copied and validated at construction. The client does not use global agents, environment proxies, `.netrc`, environment-added CA roots or an injected transport/TLS context. Explicit `allowHTTP: true` permits plaintext HTTP on a trusted local or cluster network; tokens and values are exposed there. Node/process instrumentation, debuggers and application code can still observe traffic and memory; the SDK is not a sandbox.

`timeoutMs` must be an integer from 1 through 2147483647; the default is 30000. A timer covers the asynchronous request from before DNS/connect through complete response-body receipt, including slow-progress bodies. It destroys that request on expiry. Per-call `signal` accepts an `AbortSignal`; cancellation is distinct from timeout and does not expose the signal's reason. Timers and cancellation require a responsive event loop; they cannot preempt synchronous parsing or blocked JavaScript, and are not hard process deadlines. `close()` drops the retained token reference and refuses new reads; admitted calls may finish or be cancelled by their own signals.

Segments must be nonempty well-formed Unicode without control characters or standalone `.` / `..`, at most 4096 combined UTF-8 bytes. Client tokens are 16–65536 printable ASCII bytes without whitespace. Encoded success bodies are bounded to 16 MiB before fatal UTF-8 decoding and strict parsing: exactly one object with `value` (string) or `fields` (object of strings), unique keys, no nulls, nesting, trailing data, BOM or lone surrogates. Only identity content encoding is accepted. HTTP errors preserve the numeric status, including redirects, without reading the error body; malformed HTTP framing can fail as transport errors before a status is available.

Exported fixed-message errors distinguish configuration, references, closed clients, cancellation, timeout, transport, response size and response format. `HTTPError.status` retains only the numeric status. SDK errors have no raw transport/JSON cause; client string conversion, JSON serialization and Node inspection hide endpoint, token, references and values. The SDK emits no logs. JavaScript strings and Node/HTTP/TLS buffers are garbage collected, without a zeroization guarantee; applications must protect returned secrets, logging, tracing and memory inspection.

Import the ESM source directly or vendor its complete directory with `LICENSE` under MPL-2.0. No public npm package is released. Setup and verification: [JavaScript SDK](../tech/machine-secrets.md#javascript-sdk).

### Browser reads through same-origin connect

`sdk/javascript/browser.mjs` exports a separate `Client` for a browser window, using standard Fetch, readable streams and AbortController; it imports no Node modules and needs no bundler or runtime dependency. Serve the complete source directory with its MPL-2.0 license as JavaScript modules. `new Client(endpoint, token, {timeoutMs: 30000, allowHTTP: false})`, `read`, `fields`, per-call `signal`, `close()` and exported error types follow the Node API above. CA bundles and injected transports are refused. Workers, opaque origins and nonbrowser runtimes are outside this entry point.

The endpoint must be an HTTPS origin **identical to the page's origin**, without credentials, path (including a trailing slash), query or fragment. Put the existing connect `/v1/secrets/` routes behind that origin's trusted reverse proxy; no cross-origin/CORS configuration or connect server change is provided. Explicit `allowHTTP: true` permits a same-origin HTTP deployment for a trusted local network and exposes credentials and values there. TLS trust, connections, proxies, retries and wire framing belong to the browser; there is no custom trust store, certificate bypass, socket isolation or single-network-attempt guarantee.

Requests use `mode: "same-origin"`, `credentials: "omit"`, `redirect: "error"`, `cache: "no-store"` and `referrerPolicy: "no-referrer"`. No cookies or ambient HTTP credentials are requested, no response is intentionally stored in the HTTP cache, and redirects are never followed. The browser conceals redirect status, so redirects and other browser network failures become fixed `TransportError`s. Other exposed non-200 statuses retain `HTTPError.status` without consuming their bodies. The client has no value cache or application retry; separate calls are independent and see connect's existing cache.

Successful response streams are bounded to 16 MiB before final assembly, fatal UTF-8 decoding and the shared strict string/map parser. Only identity content encoding is accepted; a visible decimal Content-Length must match and fit the bound. Fetch can decode or buffer data before JavaScript sees it; the limit covers bytes delivered to the SDK, not browser/network allocations. Literal segment, token and response-grammar validation remain as above. A request timer covers asynchronous Fetch headers and body, including progress; expiry and per-call cancellation abort that request and discard the cancellation reason. Browser scheduling and background timer throttling can delay this; blocked JavaScript and synchronous parsing cannot be preempted. `close()` refuses new reads and drops its token reference; admitted reads may finish.

Give a browser only a connect client token deliberately scoped for its user. The token and returned plaintext are accessible to page code, extensions, developer tools and any controlling service worker; this client cannot safely hide a shared server credential in a public website. Service workers can intercept Fetch and override network/cache behavior. CSP, browser policy and endpoint permission can refuse requests. The SDK emits no logs, redacts string/JSON client representations and returns fixed errors without raw causes; browser consoles/network panels can still record request URLs or failures. JavaScript strings and browser buffers have no zeroization guarantee. Store neither tokens nor returned values in URLs, browser storage, telemetry or logs. This is source-only browser connect access, not a vault web UI or a WASM cryptographic client.

## GitHub Action: command environment through connect

`.github/actions/connect-exec` is a source-only JavaScript action for Linux, macOS and Windows runners with a Node 24.22+ action runtime. It requires GitHub's `GITHUB_ACTIONS=true` environment marker and reads a connect client token from the required `token` input, fetches selected fields through the existing Node connect SDK, then runs one foreground executable with those values in its environment. The action accepts no service-account token and performs no local vault decryption. Use a trusted runner that can reach connect and pin the complete rs-pass repository to a reviewed commit; no Marketplace publication or hosted workflow execution is included.

Required inputs are `endpoint` (an HTTPS origin), `token`, `bindings` (a JSON array of `[environmentName, vault, item, field]` tuples) and `command` (a JSON array containing an absolute executable path followed by literal arguments). There are 1–64 bindings with unique case-sensitive ASCII names matching `[A-Za-z_][A-Za-z0-9_]{0,127}`. Names beginning `INPUT_`, and `RS_PASS_SERVICE_TOKEN` / `RS_PASS_CONNECT_TOKEN`, are reserved without ASCII case. Bindings use the SDK's literal segments, never expressions or recursive references. Each JSON input is at most 256 KiB; command arrays contain 1–128 well-formed, NUL-free strings with a nonempty executable. Malformed configuration, unsupported platforms and invalid references fail before network access or child startup.

On Windows, binding names are compared without ASCII case, so `PASSWORD` and `Password` cannot both be bound. Each binding replaces every inherited spelling of that variable. Remaining inherited names are canonicalized to uppercase; if a supplied environment map contains several spellings, the first lexicographic spelling wins, matching Node's Windows environment selection. The command must name an explicit `.exe` with a fully qualified local drive path, such as `C:\Tools\app.exe`; drive-relative, root-relative, UNC/device paths, alternate data streams, batch files and extensionless commands are refused before reads. Arguments use Node's standard Windows quoting; choose an executable that accepts that convention. No `cmd.exe` or PowerShell wrapper is added.

Optional `ca` supplies a PEM trust bundle (at most 1 MiB); `allow-http` defaults to `false` and requires exactly `true` to expose credentials and values over trusted-network plaintext HTTP. `request-timeout-ms` defaults to 30000, applying to each complete SDK read; reads are sequential, without retries or a fresh relay pull. Separate fields are not a transaction. `command-timeout-ms` defaults to 900000 and accepts 1–86400000. The command starts only after every field resolves, all values are NUL-free, and their combined UTF-8 size fits 16 MiB. Smaller OS argument/environment limits can still refuse startup.

Before reading, the action registers the token with GitHub's `add-mask` protocol. It registers every fetched value before starting the command, escaping protocol percent signs and line breaks. Masking depends on the runner and does not protect transformed values, artifacts, network requests or other channels. The child inherits the runner environment except all `INPUT_` variables and the two reserved token variables; explicit bindings replace inherited values. It receives disconnected stdin and inherited stdout/stderr. The action never writes values to `GITHUB_ENV`, outputs, summaries, artifacts or plaintext files. It reports only fixed operational errors; the trusted child can print or copy credentials and can use the runner's normal workflow facilities. Runner administrators, same-user processes and JavaScript memory inspection remain trusted; strings and process/OS buffers have no zeroization guarantee.

No implicit shell, substitution, automatic restart or refresh is provided. The executable and its arguments, working directory (the runner's current directory), inherited environment and workflow must be trusted. The action preserves a normal numeric child exit code. On a field/startup failure, command timeout, SIGINT or SIGTERM it fails; cancellation aborts an active read. Windows also handles console SIGBREAK. On Unix, timeout or cancellation sends the direct child SIGTERM, allows one second, then sends SIGKILL if needed and waits for that child. Windows terminates the direct process immediately and waits for close, without a graceful interval. Forced termination of the action, Windows console closure, service-control events and OS shutdown do not guarantee cleanup. Descendants, detached processes and runner crashes remain the runner supervisor's responsibility. Values already copied cannot be revoked. Cross-step secret export, OIDC authentication, writes, direct relay access and credential rotation remain outside this slice. Local subprocess tests do not validate Windows process behavior or GitHub runner signal forwarding; real runner checks remain required. Setup and verification: [GitHub Action](../tech/machine-secrets.md#github-action).

## GitLab CI: command environment through connect

The [source CI/CD component](../tech/machine-secrets.md#gitlab-cicd-component) wraps the same jobs. Choose a job name, stage and runner shell, and supply a trusted runtime checkout matching the component revision. Catalog publication remains pending.

`.gitlab/ci/connect-exec.yml` supplies source-only job templates for trusted runners with Node 24.22+: `.rs-pass-connect-exec` for Linux/macOS sh/bash and `.rs-pass-connect-exec-windows` for Windows PowerShell Desktop/Core (`powershell`/`pwsh`). Choose the template matching the runner shell; it does not configure or select that shell. It runs the complete reviewed rs-pass checkout's `.gitlab/ci/connect-exec/index.mjs`, using the existing Node connect SDK and direct-child supervisor. The caller includes the template, extends that hidden job, and provides a reachable connect service. `GITLAB_CI=true` is required to prevent accidental local use; it is not authentication. A published CI/CD Catalog component remains planned.

Required environment inputs are `RS_PASS_CONNECT_ENDPOINT` (an HTTPS origin without a path or trailing slash), `RS_PASS_CONNECT_TOKEN` (a connect client token, never a service-account token), `RS_PASS_CONNECT_BINDINGS` (JSON `[environmentName, vault, item, field]` tuples) and `RS_PASS_CONNECT_COMMAND` (JSON array of an absolute executable path and literal arguments). The template defaults `RS_PASS_SOURCE_DIR` to `CI_PROJECT_DIR`; override it with the complete rs-pass checkout's absolute path when vendored. Keep the token in a protected, masked GitLab CI/CD variable with expansion disabled, never in YAML, an argument or source control. The token must be a variable value, not a GitLab file-variable path.

There are 1–64 unique case-sensitive ASCII binding names matching `[A-Za-z_][A-Za-z0-9_]{0,127}`. Names beginning `RS_PASS_`, `CI_` or `INPUT_`, and `GITLAB_CI`, are reserved without ASCII case. Each JSON input is at most 256 KiB. Commands contain 1–128 well-formed, NUL-free strings; no shell, interpolation or placeholder expansion is added. References use the SDK's literal segment validation and encoding. Every binding, reference, command and option is validated before reads or child startup. Debug trace and service debug logging must be absent, empty or exactly `false`; other `CI_DEBUG_TRACE` / `CI_DEBUG_SERVICES` values are refused before network access. This check cannot undo logging already enabled in the runner or surrounding job.

On Windows, binding names are compared without ASCII case and normalized to uppercase; duplicate spellings are refused before reads. Inherited environment names are also canonicalized to uppercase, retaining the first lexicographic spelling when supplied with duplicates; each explicit binding replaces the inherited name. The executable must be a fully qualified local-drive `.exe`, such as `C:\Tools\deploy.exe` (extension case is ignored). Drive-relative, root-relative, UNC/device paths, alternate data streams, batch files and extensionless commands are refused before reads. The trusted executable must accept Node's standard Windows argument quoting. The template uses PowerShell only to launch Node; the wrapper adds no shell around the target command. Unix keeps case-sensitive binding names and environment contents.

Optional `RS_PASS_CONNECT_CA` contains a PEM trust bundle, at most 1 MiB. `RS_PASS_CONNECT_ALLOW_HTTP` defaults to `false`, with exactly `true` opting into plaintext HTTP. `RS_PASS_CONNECT_REQUEST_TIMEOUT_MS` defaults to 30000 (range 1–2147483647), covering each complete SDK read. `RS_PASS_CONNECT_COMMAND_TIMEOUT_MS` defaults to 900000 (range 1–86400000). Sequential reads use connect's cache, with no fresh relay pull, retry or transaction across fields. All reads must succeed, every value must be NUL-free, and their combined UTF-8 size must fit 16 MiB before the child starts. Empty values are allowed; smaller OS environment/argument limits can still refuse startup.

Only the child receives fetched values. It inherits the current job environment except all `RS_PASS_` and `INPUT_` variables (without ASCII case), then explicit bindings replace inherited values. Stdin is disconnected; stdout/stderr are inherited. The wrapper prints no token, value, mask protocol, reference or command, writes no plaintext/dotenv/artifact file and exports nothing to later script commands, jobs or `after_script`. Fetched values are **not registered for GitLab log masking**. The trusted command can print them, use runner facilities, write files or send them elsewhere. Review its logging and runner artifact/cache policy. Runner administrators, same-user processes, the job's code and inherited runtime environment are trusted; JavaScript and OS copies have no zeroization guarantee.

The working directory is the job's current directory. A normal numeric child exit code is preserved. Field/startup failure, command timeout, SIGINT or SIGTERM fails with only `rs-pass connect GitLab job failed`; active reads are aborted. Windows also handles console Ctrl+Break (`SIGBREAK`). Unix timeout/cancellation sends the direct child SIGTERM, waits one second, then sends SIGKILL if needed and waits for that child. Windows terminates the direct process immediately and waits for close, without a graceful interval. Node programmatic process termination on Windows does not deliver console Ctrl+C/Ctrl+Break to this wrapper. Forced wrapper termination, console closure, service-control events and OS shutdown cannot guarantee cleanup. There is no refresh or restart. Descendants, detached children, forced job termination, crashes and actual runner signal forwarding remain runner responsibilities. Copies already delivered cannot be revoked. This source template supplies no OIDC, direct relay decryption, writes, rotation, cross-job exports or GitLab server configuration. Local tests do not validate GitLab YAML merging, runner cancellation, deployed TLS or protected-variable policies, native Windows quoting/environment behavior or console signal delivery. Setup: [GitLab CI](../tech/machine-secrets.md#gitlab-ci).

## Direct relay SDKs

The Go and JavaScript/WASM SDKs use an owner-issued `rsst1-` token and the relay URL in that token. They authenticate as the service device, verify the signed vault state and decrypt locally. Each read checks relay membership and returns one stored scalar of at most 16 MiB. Supply a full vault UUID and a full item UUID or exact, unique active title. Identifiers and fields are literal strings. One-time-code seeds and attachments are excluded. A failed read returns an error without a cached value.

Use these SDKs in a trusted process or private page. Browser use requires the relay to be reachable under the page's origin or to allow the requests through CORS. JavaScript strings and Go values have no zeroization guarantee. Treat the token and the returned plaintext as secrets. [Build and usage](../tech/machine-secrets.md#direct-relay-sdks).

## Scheduled credential rotation

Run `rs-pass service rotate` once per schedule with a dedicated editor or owner service account, an exact item UUID, a stable job directory and a positive, increasing operation ID. Retries reuse the same operation ID and directory. The job generates a replacement, runs a trusted target adapter with the current and proposed credentials on stdin, and saves the replacement to the relay after the adapter confirms it works. Supported vault fields are a login's `password` and an API credential's `key` or `secret`. Source adapters cover PostgreSQL role passwords and bearer credential APIs that implement conditional replacement.

A target failure leaves the vault value unchanged. An encrypted recovery record preserves the proposed value through a crash or relay write failure. The adapter must first check whether the replacement already works, then change the credential only if the recorded current value still matches. A completed operation ID can be retried without rotating again. Keep one writer per service token and schedule, and avoid concurrent changes to the same credential. The target and vault may temporarily differ until a retry succeeds. [Adapter and scheduler contract](../tech/machine-secrets.md#scheduled-rotation).

## Later

- Publish the [GitLab CI/CD Catalog component](../tech/release-validation.md#publication).
