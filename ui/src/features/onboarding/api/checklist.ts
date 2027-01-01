import { useQuery } from "@tanstack/react-query";
import { backend } from "@/lib/backend";
import { autofillInfoQuery, canImportFiles, isMobilePlatform } from "@/lib/platform";

export type StepId = "import" | "extension" | "autofill" | "biometric";

interface Step {
  id: StepId;
  done: boolean;
}

/** Setup steps that apply on this platform, each done or not. `undefined` while loading. */
export function useSetupSteps(): Step[] | undefined {
  const { data: info } = useQuery(autofillInfoQuery);
  const mobile = isMobilePlatform(info?.platform);
  const desktop = info?.platform === "desktop";
  const importing = canImportFiles(info?.platform);
  // The item list's own query (`features/items`, `ALL_ITEMS`): no second `item_list` call.
  const items = useQuery({
    queryKey: ["items", "list", { with_trash: true }],
    queryFn: () => backend.itemList({ with_trash: true }),
    select: (all) => all.filter((i) => !i.trashed).length,
    enabled: importing,
  });
  const extension = useQuery({
    queryKey: ["onboarding", "extension"],
    queryFn: () => backend.extensionSettings(),
    // Pairing or removing in Settings → Browser extension shows on return to the list.
    staleTime: 0,
    enabled: desktop,
  });
  const biometric = useQuery({
    queryKey: ["onboarding", "biometric"],
    queryFn: () => backend.biometricStatus(),
    enabled: info !== undefined,
  });
  if (!info || !biometric.data) return undefined;
  if (importing && items.data === undefined) return undefined;
  if (desktop && !extension.data) return undefined;
  const steps: Step[] = [];
  if (importing) steps.push({ id: "import", done: (items.data ?? 0) > 0 });
  if (desktop && extension.data?.supported)
    steps.push({ id: "extension", done: (extension.data.paired.length ?? 0) > 0 });
  if (mobile && info.supported) steps.push({ id: "autofill", done: info.enabled });
  if (biometric.data.availability !== "unsupported")
    steps.push({ id: "biometric", done: biometric.data.enabled });
  return steps;
}
