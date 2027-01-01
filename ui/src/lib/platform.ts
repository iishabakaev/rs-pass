import { queryOptions, useQuery } from "@tanstack/react-query";
import { backend, type Platform } from "./backend";

/**
 * Shared by features that differ on phones (`docs/product/mobile.md` § Not on mobile); the
 * Autofill settings live in `features/autofill`. Refetched on focus: the user turns autofill on
 * in the OS settings and comes back.
 */
export const autofillInfoQuery = queryOptions({
  queryKey: ["autofill", "info"],
  queryFn: () => backend.autofillInfo(),
  staleTime: 0,
  refetchOnWindowFocus: "always",
});

/** `undefined` while loading: show neither desktop-only nor mobile-only content yet. */
export function usePlatform(): Platform | undefined {
  return useQuery({ ...autofillInfoQuery, select: (info) => info.platform }).data;
}

export const isMobilePlatform = (platform: Platform | undefined) =>
  platform === "android" || platform === "ios";

/** Import from files on every app platform; export: desktop only (`docs/product/mobile.md`). */
export const canImportFiles = (platform: Platform | undefined) => platform !== undefined;
