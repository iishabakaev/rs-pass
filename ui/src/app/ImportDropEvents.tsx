import { Trans } from "@lingui/react/macro";
import { useNavigate } from "@tanstack/react-router";
import { FileUpIcon } from "lucide-react";
import { useEffect } from "react";
import { useDroppedFile } from "@/features/transfer/stores/dropped";
import { backend } from "@/lib/backend";

/** Desktop: a file dropped on the window opens Import & export with it; while one is dragged
 * over the window, an overlay says so. */
export function ImportDropEvents() {
  const navigate = useNavigate();
  const { drop, dragging, setDragging } = useDroppedFile();
  useEffect(() => {
    const offDrop = backend.onImportFileDropped((file) => {
      drop(file);
      void navigate({ to: "/transfer" });
    });
    const offDrag = backend.onFileDrag(setDragging);
    return () => {
      void offDrop.then((f) => f());
      void offDrag.then((f) => f());
    };
  }, [drop, setDragging, navigate]);
  if (!dragging) return null;
  return (
    <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-6 backdrop-blur-sm">
      <div
        role="status"
        className="flex flex-col items-center gap-3 rounded-xl border-2 border-dashed border-primary px-10 py-8 text-lg font-medium"
      >
        <FileUpIcon aria-hidden className="size-8" />
        <Trans>Drop to import</Trans>
      </div>
    </div>
  );
}
