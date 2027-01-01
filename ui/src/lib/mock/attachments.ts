// Browser preview uses the local file picker. File objects stay in its in-memory vault.
import { type Backend, BackendError } from "../backend";
import { snapshot } from "./items";
import type { StoredItem } from "./state";

export function attachmentCommands(
  get: (id: string) => StoredItem,
  own: (id: string) => StoredItem,
): Pick<Backend, "itemAttachmentAdd" | "itemAttachmentSave" | "itemAttachmentRemove"> {
  function active(item: StoredItem) {
    if (item.trashed_at) throw new BackendError("invalid_input");
    return item;
  }
  return {
    itemAttachmentAdd: async (id) => {
      const original = active(own(id));
      const picker = document.createElement("input");
      picker.type = "file";
      const file = await new Promise<File | null>((resolve) => {
        picker.onchange = () => resolve(picker.files?.[0] ?? null);
        picker.oncancel = () => resolve(null);
        picker.click();
      });
      if (!file) return false;
      const item = active(own(id));
      if (item !== original) throw new BackendError("locked");
      const files = item.attachments ?? [];
      if (
        files.length >= 16 ||
        files.some((f) => f.name === file.name) ||
        files.reduce((size, f) => size + f.size, file.size) > 8 * 1024 * 1024
      )
        throw new BackendError("invalid_input");
      snapshot(item);
      item.attachments = [...files, file];
      return true;
    },
    itemAttachmentRemove: async (id, name) => {
      const item = active(own(id));
      if (!item.attachments?.some((f) => f.name === name)) throw new BackendError("not_found");
      snapshot(item);
      item.attachments = item.attachments.filter((f) => f.name !== name);
      return null;
    },
    itemAttachmentSave: async (id, name) => {
      const file = active(get(id)).attachments?.find((f) => f.name === name);
      if (!file) throw new BackendError("not_found");
      const url = URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url;
      link.download = name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
      return true;
    },
  };
}
