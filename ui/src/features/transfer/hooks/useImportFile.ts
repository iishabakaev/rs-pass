import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useEffectEvent, useState } from "react";
import { backend, type ImportFile, type ImportFormat } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { exchangeStatusKey } from "../api/exchange";
import { useDroppedFile } from "../stores/dropped";

/** Picked or dropped import file, its format and the KeePass key file. `onAdopt` runs when a new
 * file replaces the current one. */
export function useImportFile(onAdopt: () => void) {
  const [file, setFile] = useState<ImportFile | null>(null);
  const [format, setFormat] = useState<ImportFormat | null>(null);
  const [keyfile, setKeyfile] = useState<string | null>(null);
  const [received, setReceived] = useState(false);
  const pick = useSecretAction(() => backend.importPick());
  const receive = useSecretAction(() => backend.credentialExchangeReceive());
  const pickKey = useSecretAction(() => backend.importPickKeyfile());
  const client = useQueryClient();
  const dropped = useDroppedFile((s) => s.file);
  const take = useDroppedFile((s) => s.take);

  const adopt = (picked: ImportFile, fromExchange = false) => {
    setFile(picked);
    setReceived(fromExchange);
    setFormat(picked.format);
    setKeyfile(null);
    onAdopt();
  };
  // A file dropped on the window (this screen open or opened by the drop).
  const onDropped = useEffectEvent(adopt);
  useEffect(() => {
    const next = dropped && take();
    if (next) onDropped(next);
  }, [dropped, take]);

  return {
    file,
    received,
    format,
    keyfile,
    pending: pick.pending || pickKey.pending || receive.pending,
    error: receive.error ?? pick.error ?? pickKey.error,
    setFormat,
    clear: () => setFile(null),
    async pickFile() {
      receive.clearError();
      const picked = await pick.run();
      if (picked.ok && picked.value) adopt(picked.value);
    },
    async receiveCredentials() {
      const next = await receive.run();
      void client.invalidateQueries({ queryKey: exchangeStatusKey });
      if (next.ok && next.value) adopt(next.value, true);
    },
    async pickKeyfile() {
      const picked = await pickKey.run();
      if (picked.ok && picked.value !== null) setKeyfile(picked.value);
    },
  };
}
