# Items

## Add and edit

- **+** (New item) lets you choose a login, secure note, card, identity, one-time password, SSH key, age key, OpenBao credential, bank account or software license. [Item types](../item-types.md)
- Open Generator next to a password field to fill it with **Use**, or open Generator in the left rail to copy a password or passphrase. After you change the options or select **Regenerate**, **Use** and **Copy** become available when the new value is ready. The browser extension uses the last settings that produced a value, even if you close the dialog right away.
- Generator → **Recently used** lists recent values you copied or used on this device, hidden by default. **Clear history** empties the list. Adding a value or clearing the list hides any revealed value and pauses row actions until the update finishes. **Reveal** and **Copy** follow the selected entry when a newer one moves it down. If the entry is gone, the list refreshes so you can choose again.
- For one-time codes, paste the setup key or `otpauth://` link, or choose **Scan QR code from image** with a PNG screenshot. The mobile login and one-time-password editors also offer **Scan QR code with camera**. Time-based codes show a countdown. For HOTP, **Generate and copy next code** advances the counter once. On iPhone, choose rs-pass in Settings → General → AutoFill & Passwords → **Set Up Codes In** to open a site's setup link or QR code in **Add verification code**.
- Websites (logins): one row per address. The rule next to it says which pages it fills on: **Base domain** (also subdomains, the default), **Host**, **Starts with**, **Exact URL**, **Regular expression** (advanced) or **Never**. The first website is the main one; **Add website** adds more. Settings → Security → *Match new websites by* changes the rule new rows start with.
- Custom fields: any number, each text, hidden, URL, email, phone, date or one-time password, optionally grouped in sections.
- Editing: stored passwords, one-time password secrets and other hidden values stay empty in the form; leave them empty to keep them. **Show current value** under the field shows the stored one for 30 s.
- Favorite: star in the item view or a switch in the form.
- **Save** stays at the bottom of the form while you scroll (on phones: top right); **Ctrl+Enter** (**Cmd+Enter** on macOS) saves from any field, **Esc** cancels.
- Secure notes use Markdown: `**bold**`, lists, `- [ ]` checklists, tables, links (they open in your browser).
- **Duplicate** (the **…** menu of an item) makes "Copy of …" with all fields in the same vault; history and passkeys are not copied.

![Items](img/items.png)

## Find and copy

- Search (press `/`) looks at titles, usernames, URLs, tags, passkey sites, card brands and last 4 digits, OpenBao addresses. The sidebar filters by vault, type, tag, favorites.
- Copy buttons copy without showing the secret; the clipboard clears itself after 30 s (Settings).
- Reveal shows a secret for 30 s.
- From the list: hover a row for copy buttons, or use Ctrl/Cmd+C (username), Ctrl/Cmd+Shift+C (password), Ctrl/Cmd+Alt+C (one-time code) on the focused row. On a phone, tap **…** or long-press a row.
- Logins: **…** → **Open website**, or **Change password on website** to go straight to the site's password page.
- Sort (arrows button): title, recently used, modified, created. All items starts with the items you used last on this device.
- Several at once: Ctrl/Cmd-click or Shift-click rows (phone: **Select items**), then favorite, tag, move to a vault or trash them together.

## History and trash

- Every change keeps the previous version: the clock button lists them, **Restore** brings one back.
- **…** → **Move to trash** (Ctrl/Cmd+Backspace) moves the item to Trash; **Undo** in the message that follows brings it back at once. Later, restore from Trash, or delete permanently: one item, the selected ones, or all with **Empty trash…**.

## Vaults

- Several vaults (e.g. personal and work): Settings → Vaults → new vault name. All open with the same password.
- Move an item: the move button in the item view. Moving into a shared vault shows all its earlier versions to the members.
- Health (heart icon) lists weak, reused and old passwords, logins without 2FA, websites on plain http:// and cards that expired or expire within 60 days ([health.md](../health.md)). **Dismiss** hides a finding you accept; **Restore dismissed** brings it back.

Import from Bitwarden, 1Password, KeePass, browsers or CXF: Import & export, or drop the file on the window ([import-export.md](../import-export.md)). **Preview** shows what the file holds and which logins you already have; **Skip duplicates** leaves those out.
