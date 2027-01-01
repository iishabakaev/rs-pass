import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { act, renderHook } from "@testing-library/react";
import type { FormEvent, ReactNode } from "react";
import { toast } from "sonner";
import { expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { useJoinWithKey } from "./useJoinWithKey";

vi.mock("@/lib/backend", async (original) => ({
  ...(await original<typeof import("@/lib/backend")>()),
  backend: { syncJoin: vi.fn() },
}));

it("first-run folder join keeps partial failure codes visible after opening the account", async () => {
  vi.mocked(backend.syncJoin).mockResolvedValue({
    joined: [],
    present: 1,
    foreign: 0,
    failed: [
      {
        vault: "work-vault",
        error: { code: "sync_failed", diagnostic: "DESK-VAULT-PROTO-FORMAT" },
      },
    ],
  });
  const notice = vi.spyOn(toast, "warning").mockImplementation(() => "toast");
  const onJoined = vi.fn();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <I18nProvider i18n={i18n}>{children}</I18nProvider>
  );
  const { result } = renderHook(() => useJoinWithKey("folder", onJoined), { wrapper });
  await act(() => result.current.submit({ preventDefault: vi.fn() } as unknown as FormEvent));
  expect(onJoined).toHaveBeenCalledOnce();
  expect(notice).toHaveBeenCalledOnce();
  const description = notice.mock.calls[0]?.[1]?.description;
  expect(description).toContain("work-vault");
  expect(description).toContain("DESK-VAULT-PROTO-FORMAT");
  vi.restoreAllMocks();
});
