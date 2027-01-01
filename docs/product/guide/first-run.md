# First run

## Create your vault

1. Open rs-pass and choose a master password: at least 12 characters, a passphrase from the Generator works well. Only you know it; nobody can reset it.
2. The Emergency Kit appears with your **Secret Key** (`RP1-…`). Print it, or use **Copy Secret Key** to put it in a safe place offline (the clipboard clears itself). You need it on every new device and to recover your account. Without master password **and** Secret Key nothing can be opened, by you or anyone else.
3. Confirm you saved it.
4. Where Touch ID, Windows Hello, Face ID or a fingerprint is set up, rs-pass offers to unlock with it: "Turn on" or "Not now". The vault opens.
5. A **Get started** card above your items lists what is left: import, browser extension, autofill (phones), biometric unlock. Close it with ×.

Lost the printout? Settings → Account → **Show Emergency Kit…** shows it again after your master password, on a device that remembers your Secret Key.

![Emergency Kit](img/emergency-kit.png)

### Saving the kit from the CLI

Use `rs-pass init --kit kit.txt` to save a second copy alongside the one printed to stdout. Choose a new file in a private directory. The same option works with `rs-pass account rekey`. The file appears at the requested path only after the whole kit has been written and synced to disk. An existing file is never overwritten.

Check the exit status and verify that the saved kit opens your vault. A pipe or a destination such as `/dev/null` can accept the output without keeping it. Keep older kits for backups and vaults that still need them.

## Unlock

- Each start and after auto-lock (15 min idle by default, screen lock, sleep; phones: 2 min in the background): enter the master password, or confirm with Touch ID / Windows Hello / Face ID / fingerprint if turned on (the prompt opens by itself; "Use master password" for the password).
- Turn biometrics on or off: Settings → Security. The master password is still asked if you have not unlocked for 14 days and after 5 failed attempts. To keep it fresh in memory, turn on "Ask for master password periodically" there.
- Lock now: the lock button or Ctrl/Cmd+Shift+L.

On macOS and Linux, a [CLI session](../cli.md#unlock-session) uses the vault's auto-lock setting unless you specify `rs-pass unlock --timeout`. A bare number means minutes. Use `1s` for one second or `PT0.5S` for half a second of inactivity. Only zero disables the idle timer. End the session at any time with `rs-pass lock`.

## A second device

The new device needs your vault from somewhere. On it choose **Join existing vault** instead of creating one:

- **Folder** or **Server**: pick the same sync folder or, on iPhone and Mac, **Use iCloud Drive** (every vault of yours there joins), or enter the server address and vault ID shown in Settings → Sync → **Add a device…** on the first device; then master password and Secret Key. Further vaults: Settings → Sync → **Get vaults from another device…** (folder, server with several vault IDs, or Direct).
- **Direct**: on the first device, open Settings → Sync → **Add a device…** → **Pairing offer…** for the vault. On the new device, paste the offer or use **Scan pairing QR code** on a phone. Choose **Connect**, compare the six digits, confirm on both devices and enter the master password. The Secret Key comes from the first device.

First set up sync on the first device: [sync.md](sync.md). Details: [desktop.md](../desktop.md) § First run and unlock.
