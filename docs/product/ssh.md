# SSH

## Keys

- `ssh_key` item (`item-types.md`). Generate Ed25519. Import OpenSSH / PEM / PKCS#8 (encrypted too), Bitwarden and 1Password `.1pux` SSH items.
- KeePass imports keep the original login and its named attachments. An enabled KeeAgent entry with an attached OpenSSH or PuTTY PPK v2/v3 private key (Ed25519 or ECDSA P-256/384/521) also creates an SSH key item with the same tags, timestamps and trash state. PPK imports authenticate the file and check that its public key matches the private key. The companion uses OpenSSH format. An encrypted source keeps its entry-password protection after conversion. An invalid UTF-8 comment in an OpenSSH key leaves the attachment on the login with a warning and no SSH key item. External files, unsupported key formats, mismatched public keys, certificates, manual-only keys and keys with agent constraints produce a warning. Disabled entries retain their files. [KeePass import](import-export.md#mapping)
- Copy/export public key; mobile stores and syncs keys, no agent.
- SSH key algorithms are item data, not vault crypto; one-scheme rule does not apply.

## Agent

- Desktop app and CLI (`ssh-agent` subcommand). macOS/Linux: Unix socket, wired via `IdentityAgent` in `~/.ssh/config` or `SSH_AUTH_SOCK`. Windows: named pipe for OpenSSH for Windows.
- The CLI asks in the terminal. The desktop asks in a native dialog showing the key, host information and requesting process. An eligible approval can be remembered for that process.
- Locked vault: key list comes from index tier; signing asks unlock.
- Key choice: agent offers only keys whose `hosts[]` match destination, known from `session-bind@openssh.com` (OpenSSH ≥ 8.9). Older clients: all keys offered; docs suggest `IdentityFile <key>.pub` + `IdentitiesOnly yes`. Prevents `Too many authentication failures`.
- Forwarded agent requests (`session-bind` forwarding flag) always prompt, never remembered.
- Git SSH commit signing works through agent.
- Request diagnostics use the existing CLI and desktop logs; see [diagnostics.md](diagnostics.md). Debug logging records decisions and outcomes without key, host, process or signed content.

## Current scope (crate `ssh-agent`, CLI, desktop)

- The agent lists and signs with Ed25519 and ECDSA keys. The vault also stores and syncs RSA and DSA keys. The agent skips those keys and warns at startup. Generate an Ed25519 key with `rs-pass add ssh_key --generate`.
- Private keys: OpenSSH format, passphrase from the item applied; loaded per signature, never cached. Encrypted keys with more than 1024 bcrypt-pbkdf rounds are refused (the key file picks its own count).
- Host rules: `session-bind` host key is verified (server signature over the session id), then looked up in `~/.ssh/known_hosts`: plain entries match item `hosts[]` patterns (`*`, `?`), hashed entries match literal item hosts only. A second binding on a non-forwarding connection is refused. Keys without `hosts[]` match everywhere; no `session-bind` (OpenSSH < 8.9): all keys.
- Approval per signature: no / once / this process for 10 minutes. The prompt shows pid and executable path; a remembered approval is keyed by pid + process start time (OS process table), so a later process reusing the pid is asked again; without a known start time nothing is remembered. Forwarded requests: no / once only. No approve-all mode.
- CLI `rs-pass ssh-agent [--socket <path>]` (default: random 0700 directory in the temp dir; socket 0600): unlocks the vault, prints a shell-quoted `SSH_AUTH_SOCK=...; export SSH_AUTH_SOCK;` after binding and setting permissions, then prompts in its own terminal. On Unix, use a private directory for `--socket`. A live socket or an inconclusive probe stops startup without announcing an address. Only a socket that refuses connections is reclaimed. `ssh-add -x` locks: nothing is listed or signed until the agent is restarted; agent-protocol unlock is refused. On Windows the CLI prints `serving on <pipe>` only after it opens the named pipe (default `\\.\pipe\openssh-ssh-agent`). If the name is taken, startup fails with empty stdout and the first agent keeps serving. Native Windows behavior still needs release validation.
- Configure signature verification in Settings → SSH agent. See [desktop approval](#desktop-app).

## Desktop app

Turn on **Verify each SSH signature with Touch ID or Windows Hello** to require a fresh system check for each signature on this device. Review the key fingerprint, requesting process, host and any forwarding warning, then choose **Verify once…**. Cancellation, timeout and unavailable verification refuse the signature. Changing the setting requires the master password and invalidates remembered approvals. The default is the existing confirmation dialog. Windows Hello may use the device PIN. Vault unlock remains a separate step.

- Settings → SSH agent: device-local toggle, off by default. On = the app listens now and at every start, while it runs.
- macOS/Linux: socket `<app data dir>/ssh-agent/agent.sock` (directory 0700, socket 0600; a stale socket from a crash is replaced, a live one is an error). The card shows the path and a copyable `export SSH_AUTH_SOCK='<path>'` line; or set `IdentityAgent "<path>"` in `~/.ssh/config`. Windows: pipe `\\.\pipe\openssh-ssh-agent` (fails while the Windows OpenSSH agent service holds it; compile-gated, untested).
- Approval: native dialog, also with the main window hidden. Shows app name (macOS bundle or executable), pid, executable path, key title and fingerprint, matched host rule, server key fingerprint, forwarding warning. Buttons: Allow once / Allow 10 minutes / Deny; "Allow 10 minutes" only under the rules above. Closing the dialog or no answer within 60 s = deny. One dialog at a time.
- Locked vault: keys are still listed (from the cache below). A signature first asks approval, then shows the app's unlock screen with a notice and waits up to 60 s for unlock; then signs, else fails. `ssh-add -x` locks the app like the Lock button. Agent-protocol unlock is refused.
- Key cache: public data only (item id, title, OpenSSH public key, host patterns) in `<app data dir>/ssh-keys.json` (0600), the same data the index tier holds; updated from the vault while unlocked (on every listing and before lock), deleted when the agent is turned off. Private keys are decrypted per signature and never cached.
