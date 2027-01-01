import { useQuery } from "@tanstack/react-query";
import { backend } from "./backend";
import { usePlatform } from "./platform";

/**
 * Where a folder sync can come from: a picked folder (desktop, Android) and rs-pass's iCloud Drive folder
 * (macOS, iOS). `offered`: the Folder tab shows; without a picker it is the iCloud tab.
 */
export function useFolderSources() {
  const platform = usePlatform();
  const icloud =
    useQuery({
      queryKey: ["sync", "icloud"],
      queryFn: () => backend.syncIcloudSupported(),
      staleTime: Number.POSITIVE_INFINITY,
    }).data ?? false;
  const picker = platform !== "ios";
  return { picker, icloud, offered: picker || icloud };
}
