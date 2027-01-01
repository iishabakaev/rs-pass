# SSH agent

1. Add your key: New item → SSH key; generate an Ed25519 key or paste an existing one (OpenSSH or PEM, encrypted keys with their passphrase). Optional host patterns limit where the key is offered. RSA keys are stored but not used by the agent.
2. Settings → SSH agent → turn on (desktop only).
3. Use the shown line in your shell profile: `export SSH_AUTH_SOCK='…'`, or `IdentityAgent "…"` in `~/.ssh/config`.
4. Check: `ssh-add -L` lists the keys. Each signature (ssh, git) shows a dialog: **Allow once**, **Allow 10 minutes** (this program), **Deny**.

While rs-pass is locked, keys are still listed; a signature asks you to unlock. Git commit signing works through the agent. CLI alternative: `rs-pass ssh-agent`. Details: [ssh.md](../ssh.md).
