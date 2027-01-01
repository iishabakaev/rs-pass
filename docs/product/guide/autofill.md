# Autofill

## Browsers on the desktop

1. Install the rs-pass extension: Chrome, Chromium, Brave, Edge or Firefox; Safari on macOS comes as "rs-pass for Safari" (open it once, then turn it on in Safari → Settings → Extensions).
2. In rs-pass: Settings → Browser extension → turn on your browser family.
3. Extension toolbar button → **Pair**. The desktop shows a system dialog with a code: allow only if it matches the code in the extension. Each browser and profile pairs on its own.

Then, while the desktop app runs:

- Click a login field to see matching logins. Use the arrow keys and Enter, or click a login, to fill after unlocking. After one desktop unlock per app launch, eligible titles and usernames can appear while locked. Choose Settings → Security → **Suggest only when unlocked** to hide all locked suggestions. Individual vaults and logins can also be excluded.
- Time-based one-time-code fields get the current code. HOTP requires the explicit **Generate and copy next code** action in the popup and advances its counter even if clipboard delivery fails.
- After signing in with a new or changed password, rs-pass offers to save or update it.
- Passkeys: sites that offer passkeys create and use them through rs-pass; "Use another device" hands over to the browser.

Remove a paired browser: Settings → Browser extension. Details: [browser-extension.md](../browser-extension.md).

## Android and iOS

- Android: Settings → Passwords & autofill → rs-pass. iOS: Settings → General → AutoFill & Passwords → rs-pass. rs-pass Settings → Autofill links there.
- Matching logins are suggested in apps and browsers; choosing one asks for unlock, then fills. Android supports biometrics or the master password; the iOS extension uses biometrics and asks to open the app when those are unavailable. Passkeys can be created and used on iOS and in supported Android browsers (Chrome stable and Firefox stable). In native Android apps, rs-pass can also create and use a passkey when the site authorizes the installed app through Digital Asset Links. On iOS, sites may also upgrade an account rs-pass just filled to a passkey automatically.
- Only the authorized device offers generation and transfer of counter codes. This applies to login, standalone and custom HOTP fields. After transfer, sync both devices before generating on the destination. A read-only vault, restored copy or exhausted counter cannot generate a code.
- Built-in login HOTP fields appear in the unlocked classic AutoFill code list. Confirm **Generate and fill** to advance the counter and fill once; cancelling the confirmation consumes nothing. A delivery failure after consumption may skip a counter. For a standalone code or a custom field, choose **Other counter codes**, then check the item and destination before confirming.
- When iOS 26.2 or later requests a new password without site rules, its suggestions include a strong password, a letters-and-digits password and a passphrase. Saving the chosen password requires a separate save offer after submission.
- On Android 10 or later, a native app can collect the username and password on separate screens. Choose **Save** in Android's offer, unlock rs-pass and confirm the captured username.
- **Suggest while locked** (on by default) shows titles and usernames before you unlock. Turn it off entirely, per vault (Settings → Autofill), or per login ("Hide while locked" in its edit form).

## Set up a code

- On iOS, open a setup link and unlock within ten minutes of receiving it. Reopening the dialog uses the remaining time. A newer link replaces the current request. Check the vault and login before confirming a replacement. If the login changes, select it again.
- In the editor, choose **Scan QR code from image** and select a PNG screenshot up to 64 MiB. Cancelling or locking leaves the field unchanged. On iOS the app removes its temporary picker copy. The original screenshot stays with you. Save the item to keep the code.

Details: [mobile.md](../mobile.md) § Autofill.
