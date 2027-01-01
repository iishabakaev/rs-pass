# Unlock with a YubiKey

On desktop and the CLI, use your master password and a USB YubiKey to unlock without entering the Emergency Kit Secret Key. Enrollment is per vault and local to this data directory. The desktop app enrolls the personal vault and opens its account as usual. The CLI enrolls the vault selected by `--vault`.

Install the standalone [YubiKey Manager CLI](https://docs.yubico.com/software/yubikey/tools/ykman/Install_ykman.html). Make `ykman` available on PATH to rs-pass. The macOS app also checks the usual Homebrew locations. Connect one YubiKey with the OTP application enabled and a slot configured for HMAC-SHA1 challenge-response. Use a dedicated slot with a random credential and touch required. Programming a slot can overwrite an existing credential. rs-pass reads the configured slot and never programs it. [Yubico OTP commands](https://docs.yubico.com/software/yubikey/tools/ykman/OTP_Commands.html)

1. On desktop, open **Settings → Security → YubiKey**, choose the configured slot, enter your master password and touch the key when it flashes.
2. At the lock screen, open the password form if biometrics appear first. Enter your master password, choose **Unlock with YubiKey**, and touch the key when it flashes. If the challenge fails, reconnect the key and try again.
3. From the CLI, enroll with `rs-pass hardware-key enroll --slot 2`. Check enrollment with `rs-pass hardware-key status`. Use `rs-pass --yubikey list` or, on macOS or Linux, `eval "$(rs-pass --yubikey unlock)"` to start an unlock session.

If the key is lost, use the ordinary unlock with your master password and your stored Secret Key or Emergency Kit. Remove the enrollment from Security settings or with `rs-pass hardware-key remove` using those credentials. Then enroll a replacement. Changing the account's Secret Key invalidates the enrollment. If you kept a copy of both an old vault and its local enrollment, the old credentials can still open that copy.

This is an optional unlock path. A profile with a remembered Secret Key can still open with the master password alone, and enrolled biometrics still work. CLI users can use `--no-keystore` to avoid remembering a Secret Key in a fresh profile. Sync, vault files and backups still use the normal master password and Secret Key format. Enrollment travels with a copied data directory only if its separate enrollment file is copied. Mobile and the web vault use their normal unlock methods. [Cryptographic design](../tech/crypto.md#yubikey-unlock)
