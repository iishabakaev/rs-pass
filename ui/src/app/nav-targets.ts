export type NavTarget = "/items" | "/generator" | "/health" | "/transfer" | "/settings";

/** Screens in rail order; Cmd/Ctrl+1… opens them. Import (& export) only where `canImportFiles`. */
export function railTargets(transfer: boolean): NavTarget[] {
  return [
    "/items",
    "/generator",
    "/health",
    ...(transfer ? (["/transfer"] as const) : []),
    "/settings",
  ];
}
