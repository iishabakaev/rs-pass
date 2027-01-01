import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { keyPlatform } from "@/lib/shortcuts";
import { useShortcutRecorder } from "./useShortcutRecorder";

const KEY = ["quick", "shortcut"] as const;

/** The stored Quick Access shortcut (`null` = off), its save, and the recorder for a new one. */
export function useQuickShortcut() {
  const client = useQueryClient();
  const platform = keyPlatform();
  const { data: stored } = useQuery({ queryKey: KEY, queryFn: () => backend.quickShortcut() });
  const save = useMutation({
    mutationFn: (next: string | null) => backend.quickSetShortcut(next),
    onError: toastError,
    onSettled: () => client.invalidateQueries({ queryKey: KEY }),
  });
  const recorder = useShortcutRecorder(platform, (accel) => save.mutate(accel));
  const shown = recorder.pending ?? (recorder.recording ? null : stored);
  return { platform, stored, save, recorder, shown };
}
