# Share a copy or a vault

- **Send a login once.** Use an [expiring item link](#send-an-item-once). If you changed the password yesterday, the recipient gets today's login without the saved passwords it replaced. Check all current fields first. The copy can include notes, custom fields and a time-based one-time password secret.
- **Work together.** [Invite members](#invite) only if they should see every item in the vault, including earlier versions and future changes. Even a viewer can keep a copy. The [access log](#roles-leaving-removing) cannot tell you every time someone looks at a password.

## Send an item once

You must own the vault and attach it to a sync server that allows snapshot links. Both [self-hosted modes](../server.md) support them. The recipient needs access to that server. The link includes its address and path, so use a public server path. Never share a private relay address.

1. In **Settings → Vaults**, open **Snapshot shares** beside the vault. Choose **Send and manage → Expiring item link**.
2. Select one active item, set an expiry and leave **Allowed openings** at **1**. The snapshot excludes attachments, passkeys, password history and counter-based codes. Later edits stay in your vault.
3. Optionally add a passphrase. Confirm with your master password and select **Create and copy link**. Send the complete link privately and any passphrase separately.
4. The recipient can select **Open item** in a browser if the server provides the browser assets. To save a copy instead, open **Snapshot shares → Receive** beside a writable vault in rs-pass, choose **Open item link** and paste the full link. Neither option adds a member.

The server counts deliveries. A lost response or failed save can use the only opening. Revoke a link in **Send and manage** to stop future deliveries. Copies already received remain usable. [Snapshot limits](../sharing.md#share-a-single-item-by-link)

## Invite

Create a separate vault in **Settings → Vaults**. Your personal vault stays private. **Moving an item gives members its full history**, including old passwords, and removes it from the source vault. Review the [history](items.md#history-and-trash) before moving anything. Set up a sync method everyone can use.

For Direct sync, send an [invitation by QR or link](../sharing.md#invite-by-qr-or-link) from the vault's Sharing dialog. Share its one-time code separately.

For a shared folder or server, use the member key.

1. The other person sends you their **member key**: Settings → Account → Copy member key.
2. Settings → Vaults → people icon of the vault → paste the key → **Check key**.
3. Compare the **safety number** with the one they see in Settings → Account, by phone or in person. Not through the channel the key came from.
4. Tick "The safety numbers match", pick a role (owner, editor, viewer), enter your master password, **Invite**.
5. They choose **Settings → Vaults → Join a vault shared with you** and select the shared folder or [join by server](#join-by-server) with the vault ID you give them.

![Invite](img/sharing.png)

## Join by server

For an invitation, choose **Server** in **Join a vault shared with you**. To add your own missing vaults to an unlocked account, use **Settings → Sync → Get vaults from another device… → Server**. Get the IDs from **Add a device…** on the other device.

Enter the full server address, including any path prefix, and the vault IDs, one per line. A label ending in `/…` hides the path. Get the complete address privately from the provider or administrator. The field masks it by default. **Show** reveals it until you leave the field. Submitting or switching tabs clears the address, so enter it again to retry. If the vaults are already on this device, you can open the existing copies.

## Roles, leaving, removing

- Owners change roles and remove members (master password each time). A removed member keeps what already synced to their devices: change those passwords.
- Members leave with **Leave vault…**; the creator cannot leave. The read-only copy stays until you delete it from this device (trash icon in Settings → Vaults).
- Machines (CI, Kubernetes) use [service accounts](../machine-secrets.md). On a sync server, owners can open **Access log…** to see which member devices and service accounts fetched nonempty batches of changes, the items in those batches, time and source IP. A sync can fetch data nobody opens. Empty syncs, cached reads and individual field or Connect requests get no separate entry. [Access auditing](../machine-secrets.md#reads-and-access-auditing)

Details: [sharing.md](../sharing.md).

## Snapshot shares

For [delayed emergency access](../sharing.md#emergency-access), choose selected items or the whole vault in **Send and manage**. Whole-vault access includes saved password history, attachments and passkeys. Verify the contact's member key and safety number from **Settings → Account**. Confirm with your master password and send the link privately. Review requests or revoke access in the same panel.

The contact opens **Receive** beside the destination vault, pastes the full link and chooses **Request emergency access**. Tell the owner about the request and use **Claim emergency snapshot** when the wait ends.
