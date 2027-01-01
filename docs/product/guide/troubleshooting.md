# Troubleshooting

| Problem | What to do |
|---|---|
| The CLI cannot deliver the Emergency Kit anywhere | If stdout fails and there is no usable `--kit` file, the command exits with code 1. `init` leaves no new vault. `account rekey` leaves the old key in use. Retry with a writable destination. |
| Only one copy of the kit was delivered | If stdout fails, keep the kit file. If the file fails during delivery, save the printed kit immediately. In that case `init` reports that it created the vault and exits with code 1, while `account rekey` warns and continues. |
| `rs-pass unlock` cannot print the session export | The command exits with code 1 and cancels the new session, including its MCP access. A previous session in that profile may already have ended. Discard any partial output and run `unlock` again with writable stdout. |
| "Wrong master password or Secret Key" on a new device | The Secret Key is on your Emergency Kit (`RP1-…`); case, spaces and hyphens do not matter, the master password is case-sensitive. |
| Forgot the master password | Nobody can reset it, rs-pass included; without it the vault stays closed. To use rs-pass again on this device: unlock screen → **Forgot master password?** → **Start over** sets the old vaults aside and opens first run ([desktop.md](../desktop.md) § First run and unlock). Keep the password written down with your Emergency Kit if you might forget it. |
| Extension says the app is not running | Start rs-pass and unlock it; in Settings → Browser extension turn your browser on; pair again if you removed the pairing. |
| Extension shows nothing on a site | Unlock the desktop once after starting it. Check the login's Websites and matching rule. For suggestions while locked, check the device, vault and login settings in [Browser extension](../browser-extension.md#privacy-and-security). |
| Safari extension missing | Open "rs-pass for Safari" once; unsigned test builds need Develop → "Allow Unsigned Extensions" after each Safari start. |
| Sync error toast | Settings → Sync shows the error. Folder: is the folder still synced by its app? Server: reachable, registration token? |
| "Join again with the new Secret Key" | Your Secret Key was changed on another device: enter the new one ([lost-device.md](lost-device.md)). |
| "This vault was made by a newer rs-pass" | Update the app on this device. |
| SSH: `Too many authentication failures` | Give keys host patterns, or use `IdentitiesOnly yes` with `IdentityFile <key>.pub` ([ssh.md](../ssh.md)). |
| Vault locks too often | Settings → Security → Lock after inactivity. It also locks with the screen lock and on sleep. |
