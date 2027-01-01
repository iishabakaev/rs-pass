# Sync

Every device keeps the whole vault and works offline; sync exchanges encrypted item changes and signed synchronization metadata. Each vault syncs on its own, and vaults can use different options (e.g. Personal and Family on a server, Work in a folder). Settings → Sync lists every vault with how it syncs.

## Which one

| Option | Choose it when | You need |
|---|---|---|
| **Folder** | you already use iCloud Drive, Dropbox or Syncthing | the synced folder on each desktop or Android device; iPhone and Mac can use **Use iCloud Drive** |
| **Server** | devices are rarely on at the same time, phones included, or you share with people who are | a sync server ([server.md](../server.md)) |
| **Direct** | your own devices meet on the same network (or through a relay), without a sync server | both devices running at once; iPhone discovery needs an entitled build and Local Network access |

The folder or server cannot read item contents. Signed metadata, including device names and platforms, remains readable ([privacy](../privacy.md#your-vault)). Losing the sync copy does not erase the full vaults kept on devices.

## Set up

With several vaults, first tick the vaults to set up (all that do not sync yet are ticked; **Set up** next to a vault picks only that one). Then pick the tab **Folder**, **Server** or **Direct** (on iPhone, Folder is **iCloud**). Its button applies to every ticked vault.

- Folder: Settings → Sync → **Folder** → **Choose sync folder…**. Several vaults can share one folder: each gets its own subfolder named by its vault ID.
- iCloud Drive (iPhone, Mac): Settings → Sync → **iCloud** (Mac: **Folder**) → **Use iCloud Drive**. Every device of the Apple ID finds the same folder (`iCloud Drive/rs-pass`); a Mac app built from source finds it only after the iPhone or a downloaded Mac app used it.
- Server: Settings → Sync → **Server** → server address (and a registration token if the server asks) → **Connect to server**. The panel shows the vault ID other devices join with.
- Direct: Settings → Sync → **Direct** → **Use direct sync**; relay and local network discovery are off unless you turn them on. Under **Add a device…**, choose **Pair all my Direct vaults…** or a single vault’s **Pairing offer…**. On the new device choose **Join → Direct**. On an already unlocked device choose **Settings → Sync → Get vaults from another device… → Direct**.
  On a phone, use **Scan pairing QR code** to enter the offer displayed on the other device, paste its text, or type the pairing code. Without LAN discovery, expand **Peer contact for pairing without local discovery** on the offering device and enter it in **Public peer contact** on the joining device. Tap **Connect** and compare the confirmation code on both devices.

Then add devices: Settings → Sync → **Add a device…** shows folders, server hosts, vault IDs and pairing offers. A server address ending in `/…` hides the path. Enter the complete address from your provider or administrator on the new device. You can also use `rs-pass sync server-url` in a private terminal. Keep the address out of screenshots, logs and public invitations. A URL typed on the command line can appear in the process list and shell history. See [A second device](first-run.md). To add another vault of yours, choose **Get vaults from another device…**. Join other people’s vaults in Settings → Vaults ([sharing.md](sharing.md)).

![Sync settings](img/sync.png)

## Day to day

- Sync runs on unlock and every minute while the app runs. Desktop folder sync also runs on folder changes. **Sync now** (in the header next to Lock, Ctrl/Cmd+Shift+S, or in the browser extension popup) syncs every vault and names any vault that failed. The button in a vault's Settings → Sync panel syncs that vault. The device list shows when each device last synced. **Revoke…** shuts out a lost or old device after you enter your master password.
- Two edits of the same field: the later one wins, the other stays in the item's history.
- For a partial join, keep the local vault, correct the reported problem and run **Sync now** or `rs-pass sync` again. After [restoring a backup](backup.md), keep the replaced file too. A successful local replacement can still leave pending log checks, especially when a Direct peer is offline.

## Moving to another server

1. Make independent copies and sync the participating devices with the old server if it is available. Include a writer that has received any permanent deletions. A device that never received a change cannot carry it over.
2. Start with the creator’s up-to-date device. Disconnect the server on this device with `rs-pass sync detach --transport server`. Other active methods keep their signed history. Disconnecting the last method starts new logs. **Delete from server…** deletes the remote copy for everyone and is unnecessary for a move.
3. Use `rs-pass sync attach --server <new-url>` with the full address, including the prefix. Let the creator finish the first sync to the empty destination. Check the vault ID and membership.
4. Repeat the disconnect and attach steps on each existing device, including invited editors and viewers. Keep their local files. A viewer can read changes but cannot publish item edits. Sync everyone again and check the records before retiring the old server. Only a new device needs `sync join`.

Older versions saved addresses in readable metadata. Access the connection with `rs-pass sync status` on each device before making a new backup. Earlier files and copies may still contain the original address. Keep them private and replace a disclosed address with your provider.

Details: [sync.md](../sync.md).
