import { createFileRoute } from "@tanstack/react-router";
import { QuickAccess } from "@/features/items/quick/components/QuickAccess";

/** Quick Access window (desktop, `apps/desktop/src-tauri/src/quick.rs`); RootLayout gives it its own frame. */
export const Route = createFileRoute("/quick")({ component: QuickAccess });
