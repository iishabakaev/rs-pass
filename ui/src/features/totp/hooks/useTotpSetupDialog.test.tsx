import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { backend, type TotpSetup } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useTotpSetupDialog } from "./useTotpSetupDialog";

const navigate = vi.hoisted(() => vi.fn());
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => navigate }));
vi.mock("@/lib/backend", () => ({
  backend: {
    onTotpSetupReceived: vi.fn(),
    totpSetupPending: vi.fn(),
    totpSetupApply: vi.fn(),
    totpSetupCancel: vi.fn(),
  },
}));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.useRealTimers();
});

function delayed<T>() {
  let resolve: (value: T) => void = () => {};
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function request(id: string, remaining = 60_000): TotpSetup {
  return {
    request_id: id,
    issuer: id,
    account: null,
    remaining_ms: remaining,
    logins: [
      {
        target: { id: "same", vault_id: "work", revision: id },
        title: "Example",
        username: null,
        has_code: true,
      },
    ],
  };
}

function dialog() {
  let receive = () => {};
  vi.mocked(backend.onTotpSetupReceived).mockImplementation(async (listener) => {
    receive = listener;
    return () => {};
  });
  const client = createQueryClient();
  const hook = renderHook(useTotpSetupDialog, {
    wrapper: ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    ),
  });
  return { ...hook, receive: () => receive() };
}

it("does not apply an old replacement to B while its lookup is delayed", async () => {
  const a = request("A");
  const b = request("B");
  const late = delayed<TotpSetup>();
  vi.mocked(backend.totpSetupPending)
    .mockResolvedValueOnce(a)
    .mockReturnValueOnce(late.promise)
    .mockResolvedValue(null);
  const { result, receive } = dialog();
  await waitFor(() => expect(result.current.setup?.issuer).toBe("A"));
  const old = result.current;
  const login = a.logins[0];
  if (!login) throw new Error("missing login");
  act(() => old.pick(login));
  const replacing = result.current;
  expect(replacing.replacing).toBeTruthy();
  act(() => receive());
  act(() => {
    replacing.replace();
    old.saveNew();
    old.dismiss();
    old.pick({ ...login, has_code: false });
  });
  expect(backend.totpSetupApply).not.toHaveBeenCalled();
  expect(backend.totpSetupCancel).not.toHaveBeenCalled();
  await act(async () => late.resolve(b));
  await waitFor(() => expect(result.current.setup?.issuer).toBe("B"));
  expect(result.current.replacing).toBeNull();
  vi.mocked(backend.totpSetupApply).mockResolvedValue("work:same");
  act(() => result.current.pick({ ...login, target: { ...login.target, revision: "B" } }));
  act(() => result.current.replace());
  await waitFor(() =>
    expect(backend.totpSetupApply).toHaveBeenCalledExactlyOnceWith("B", b.logins[0]?.target, true),
  );
  expect(navigate).toHaveBeenCalledWith({ to: "/items/$itemId", params: { itemId: "work:same" } });
});

it("keeps the second link after a late cancel result and the first deadline", async () => {
  vi.useFakeTimers();
  const late = delayed<null>();
  vi.mocked(backend.totpSetupCancel).mockReturnValue(late.promise);
  vi.mocked(backend.totpSetupPending)
    .mockResolvedValueOnce(request("A", 5_000))
    .mockResolvedValueOnce(request("B"))
    .mockResolvedValue(null);
  const { result, receive } = dialog();
  const advance = async (ms: number) => {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  };
  await advance(10);
  expect(result.current.setup?.issuer).toBe("A");
  act(() => result.current.dismiss());
  await advance(10);
  expect(backend.totpSetupCancel).toHaveBeenCalledExactlyOnceWith("A");
  act(() => receive());
  await advance(10);
  await act(async () => late.resolve(null));
  await advance(5_000);
  expect(result.current.setup?.issuer).toBe("B");
  await advance(55_100);
  await advance(10);
  expect(result.current.setup).toBeNull();
  expect(backend.totpSetupCancel).toHaveBeenCalledTimes(1);
});
