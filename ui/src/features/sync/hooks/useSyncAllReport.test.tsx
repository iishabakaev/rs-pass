import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { expect, it, vi } from "vitest";
import { useSyncAllReport } from "./useSyncAllReport";

vi.mock("@tanstack/react-router", () => ({ useNavigate: () => vi.fn() }));
vi.mock("@/lib/vaults", () => ({
  useVaultList: () => [
    { id: "one", name: "Personal" },
    { id: "two", name: "Work" },
  ],
}));

it("a partial batch shows every failed vault's name and diagnostic code", () => {
  const notice = vi.spyOn(toast, "error").mockImplementation(() => "toast");
  const success = vi.spyOn(toast, "success").mockImplementation(() => "toast");
  const wrapper = ({ children }: { children: ReactNode }) => (
    <I18nProvider i18n={i18n}>{children}</I18nProvider>
  );
  const { result } = renderHook(() => useSyncAllReport(), { wrapper });
  result.current({
    attached: 3,
    total: { pulled: 1, pushed: 2, merged: 0, purged: 0, conflicts: [], errors: [] },
    errors: [
      { vault: "one", error: { code: "sync_failed", diagnostic: "DESK-SYNC-PROTO-FORMAT" } },
      { vault: "two", error: { code: "rekeyed", diagnostic: "DESK-SYNC-VAULT-REKEYED" } },
    ],
  });
  expect(notice).toHaveBeenCalledOnce();
  const [message, options] = notice.mock.calls[0]!;
  expect(message).toContain("Personal:");
  expect(options?.description).toContain("Work:");
  expect(options?.description).toContain("DESK-SYNC-PROTO-FORMAT");
  expect(options?.description).toContain("DESK-SYNC-VAULT-REKEYED");
  expect(success).not.toHaveBeenCalled();
  vi.restoreAllMocks();
});

it("refused device logs show a warning with each code instead of a success toast", () => {
  const notice = vi.spyOn(toast, "warning").mockImplementation(() => "toast");
  const success = vi.spyOn(toast, "success").mockImplementation(() => "toast");
  const wrapper = ({ children }: { children: ReactNode }) => (
    <I18nProvider i18n={i18n}>{children}</I18nProvider>
  );
  const { result } = renderHook(() => useSyncAllReport(), { wrapper });
  result.current({
    attached: 1,
    total: {
      pulled: 1,
      pushed: 0,
      merged: 0,
      purged: 0,
      conflicts: [],
      errors: [
        {
          device: "device-one",
          error: { code: "sync_failed", diagnostic: "DESK-SYNC-PROTO-SIGNATURE" },
        },
        {
          device: "device-two",
          error: { code: "sync_failed", diagnostic: "DESK-SYNC-PROTO-ROLLBACK" },
        },
      ],
    },
    errors: [],
  });
  expect(notice).toHaveBeenCalledOnce();
  const [, options] = notice.mock.calls[0]!;
  for (const text of [
    "device-one",
    "device-two",
    "DESK-SYNC-PROTO-SIGNATURE",
    "DESK-SYNC-PROTO-ROLLBACK",
  ])
    expect(options?.description).toContain(text);
  expect(success).not.toHaveBeenCalled();
  vi.restoreAllMocks();
});
