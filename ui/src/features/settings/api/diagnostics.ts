import { useMutation, useQuery } from "@tanstack/react-query";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";

/** Only loaded in About; no background refresh while the user reviews a snapshot. */
export function useDiagnosticReport() {
  return useQuery({
    queryKey: ["settings", "diagnostic-report"],
    queryFn: () => backend.settingsDiagnosticReport(),
    networkMode: "always",
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  });
}

export function useSaveDiagnosticReport() {
  return useMutation({
    mutationFn: ({ report, archive = false }: { report: string; archive?: boolean }) =>
      archive ? backend.settingsDiagnosticArchive(report) : backend.settingsDiagnosticSave(report),
    networkMode: "always",
    onError: toastError,
  });
}
