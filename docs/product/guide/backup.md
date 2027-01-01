# Backup and restore

Keep an independent encrypted backup before a large import or cleanup. Sync shares changes, including mistakes and permanent deletions. Restoring an older file does not undo a deletion already shared with other devices.

## Back up

In Settings → Vaults, choose **Back up** (drive icon) for the vault and pick a new file. The folder can be a symbolic link. Choose an unused filename, since the app preserves existing files and links. The CLI command is `rs-pass backup create <file>`. Keep the copy separate from the live vault and the Emergency Kit. You need the master password and Secret Key that opened the vault when you made the copy.

## Restore on desktop

1. Make a separate backup of the current vault first. Close other programs using the file. Changes you made after the snapshot and never sent to another device, folder or server may exist only in the current file.
2. In Settings → Vaults, choose **Restore from backup…**, enter the master password and pick a separate backup of the same vault. The app checks that the copy opens with your current account key and keeps the file it replaces as `<vault file>.before-restore`. If that name is taken, move the earlier copy to a safe place before retrying. If the filesystem cannot keep the original with a hard link, the app leaves it in place and stops.
3. Check the restore status and Settings → Sync. Replacing the local file is only the first step. Sync checks the saved history before publishing new edits. With Direct, a paired device may need to come online. Reconnect any unavailable sources and retry sync if a log could not be read.
4. Review the result before relying on it. Sync can replay only changes already shared, including deletions and imports. Changes made only on this device after the backup stay in the replaced file. Keep both copies until you have accounted for them. Do not run two copies of the same device as independent vaults.

For a transfer without history, use **Import & export**. An encrypted export opens with its own export password. CSV and CXF exports are plain text.

Phones recover through sync. See [sync](../sync.md#backup) and [import and export](../import-export.md).
