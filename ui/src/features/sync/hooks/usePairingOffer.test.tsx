import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { BackendError, backend, type P2pOffer, type P2pPairing } from "@/lib/backend";
import { usePairingOffer } from "./usePairingOffer";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: { onP2pPairing: vi.fn(), p2pOffer: vi.fn(), p2pMemberOffer: vi.fn() },
}));
afterEach(cleanup);

const offer = (id: string): P2pOffer => ({
  offer_id: id,
  typed_code: "1234-ABCD-1234-5678",
  peer_contact: "rspeer1-example",
  text: `rspair1-${"q".repeat(60)}`,
  qr: "data:image/svg+xml,<svg/>",
  expires_at: "2099-01-01T00:00:00Z",
});

it("keeps own-device and member progress bound to the active offer identity", async () => {
  const listeners = new Set<(event: P2pPairing) => void>();
  vi.mocked(backend.onP2pPairing).mockImplementation(async (listener) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  });
  vi.mocked(backend.p2pOffer).mockResolvedValue(offer("device"));
  vi.mocked(backend.p2pMemberOffer).mockResolvedValue(offer("member"));
  const device = renderHook(() => usePairingOffer("own-vault"));
  const member = renderHook(() => usePairingOffer("shared-vault", "member"));
  await act(async () => {
    await device.result.current.start();
    await member.result.current.start();
  });
  act(() => {
    for (const listener of listeners)
      listener({ state: "code", offer_id: "device", code: "111 222" });
  });
  expect(device.result.current.state).toMatchObject({ stage: "code", code: "111 222" });
  expect(member.result.current.state.stage).toBe("waiting");
  act(() => {
    for (const listener of listeners) listener({ state: "paired", offer_id: "member" });
  });
  expect(member.result.current.state.stage).toBe("paired");
  expect(device.result.current.state.stage).toBe("code");
  act(() => member.result.current.reset());
  act(() => {
    for (const listener of listeners)
      listener({
        state: "failed",
        offer_id: "member",
        error: "pairing_failed",
        diagnostic: "DESK-SYNC-P2P-TIMEOUT",
      });
  });
  expect(member.result.current.state.stage).toBe("idle");
  act(() => {
    for (const listener of listeners)
      listener({
        state: "failed",
        offer_id: "device",
        error: "pairing_failed",
        diagnostic: "DESK-SYNC-P2P-TIMEOUT",
      });
  });
  const failure = device.result.current.state;
  expect(failure.stage).toBe("failed");
  if (failure.stage !== "failed") throw new Error("expected pairing failure");
  expect(failure.error).toBeInstanceOf(BackendError);
  expect(failure.error).toMatchObject({ diagnostic: "DESK-SYNC-P2P-TIMEOUT" });
  expect(backend.p2pOffer).toHaveBeenCalledWith("own-vault");
  expect(backend.p2pMemberOffer).toHaveBeenCalledWith("shared-vault");
});
