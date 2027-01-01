import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type BrowserFamily, backend, type ExtensionSettings } from "@/lib/backend";

const key = ["extension", "settings"] as const;

/** Pairing happens in a native dialog: the list refreshes when this window gets focus back. */
export const useExtensionSettings = () =>
  useQuery({
    queryKey: key,
    queryFn: () => backend.extensionSettings(),
    staleTime: 0,
    refetchOnWindowFocus: "always",
  });

function useSettingsMutation<V>(fn: (vars: V) => Promise<ExtensionSettings>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: (settings) => client.setQueryData(key, settings),
  });
}

export const useInstallHost = () =>
  useSettingsMutation(({ family, enabled }: { family: BrowserFamily; enabled: boolean }) =>
    backend.extensionInstall(family, enabled),
  );

/** The extension folder inside the app bundle (`null`: none in this build). */
export const useExtensionFolder = (family: BrowserFamily) =>
  useQuery({
    queryKey: ["extension", "folder", family],
    queryFn: () => backend.extensionFolder(family),
    staleTime: Number.POSITIVE_INFINITY,
  });

export const useShowExtensionFolder = (family: BrowserFamily) =>
  useMutation({ mutationFn: () => backend.extensionShowFolder(family) });

export const useFirefoxPackage = (enabled: boolean) =>
  useQuery({
    queryKey: ["extension", "firefox-package"],
    queryFn: () => backend.extensionFirefoxPackage(),
    enabled,
    staleTime: Number.POSITIVE_INFINITY,
  });

export const useUnpair = () => useSettingsMutation((id: string) => backend.extensionUnpair(id));
