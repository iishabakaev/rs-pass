import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { BackendError, backend, type VaultSummary } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { JoinDirectFlow } from "./JoinDirectFlow";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: {
    autofillInfo: vi.fn(),
    p2pMemberJoinStart: vi.fn(),
    p2pInvitationJoinStart: vi.fn(),
    p2pJoinStart: vi.fn(),
    p2pScanOffer: vi.fn(),
    p2pScanCancel: vi.fn(),
    p2pJoinConfirm: vi.fn(),
    p2pJoinMember: vi.fn(),
    p2pJoinVault: vi.fn(),
    p2pJoinFinish: vi.fn(),
    p2pJoinCancel: vi.fn(),
  },
}));

const OFFER = `rspair1-${"q".repeat(60)}`;
const joined: VaultSummary = {
  id: "1f1e1d1c-1b1a-4918-9716-151413121110",
  name: "Family",
  personal: false,
  items: 0,
  role: "editor",
  shared: true,
  can_leave: true,
  archived: false,
  suggest_while_locked: true,
  can_recreate: false,
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(backend.autofillInfo).mockResolvedValue({
    platform: "android",
    supported: true,
    enabled: true,
    suggest_locked: true,
  });
  vi.mocked(backend.p2pScanCancel).mockResolvedValue(null);
  vi.mocked(backend.p2pMemberJoinStart).mockResolvedValue("482 917");
  vi.mocked(backend.p2pJoinConfirm).mockResolvedValue(null);
  vi.mocked(backend.p2pJoinMember).mockResolvedValue(joined);
  vi.mocked(backend.p2pJoinCancel).mockResolvedValue(null);
});
afterEach(cleanup);

function renderMember() {
  return render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <JoinDirectFlow mode="member" />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

function connect() {
  fireEvent.change(screen.getByLabelText("Pairing offer"), { target: { value: OFFER } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
}

it("joins through the member-only commands without asking for owner credentials", async () => {
  renderMember();
  expect(screen.queryByRole("status")).toBeNull();
  connect();
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  expect(await screen.findByText("Joined Family")).toBeTruthy();
  expect(screen.getAllByRole("status")).toHaveLength(1);
  expect(backend.p2pMemberJoinStart).toHaveBeenCalledWith(OFFER);
  expect(backend.p2pJoinMember).toHaveBeenCalledOnce();
  expect(backend.p2pJoinStart).not.toHaveBeenCalled();
  expect(backend.p2pJoinVault).not.toHaveBeenCalled();
  expect(backend.p2pJoinFinish).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Master password")).toBeNull();
  expect(screen.getByText(/Joined means installed/)).toBeTruthy();
});

it("fills an offer from the camera without connecting, and preserves the field on cancel", async () => {
  vi.mocked(backend.p2pScanOffer)
    .mockResolvedValueOnce({ status: "cancelled" })
    .mockResolvedValueOnce({ status: "offer", text: OFFER });
  renderMember();
  const scan = await screen.findByRole("button", { name: "Scan pairing QR code" });
  const field = screen.getByLabelText<HTMLTextAreaElement>("Pairing offer");
  fireEvent.change(field, { target: { value: "pasted text" } });
  fireEvent.click(scan);
  await waitFor(() => expect((scan as HTMLButtonElement).disabled).toBe(false));
  expect(field.value).toBe("pasted text");
  fireEvent.click(scan);
  await waitFor(() => expect(field.value).toBe(OFFER));
  expect(backend.p2pScanOffer).toHaveBeenCalledWith(expect.any(Number), true);
  expect(backend.p2pMemberJoinStart).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByText("482 917")).toBeTruthy();
  expect(backend.p2pMemberJoinStart).toHaveBeenCalledWith(OFFER);
});

it("cancels the pending native scanner when the join form closes", async () => {
  vi.mocked(backend.p2pScanOffer).mockImplementation(() => new Promise(() => {}));
  const view = renderMember();
  fireEvent.click(await screen.findByRole("button", { name: "Scan pairing QR code" }));
  const scanId = vi.mocked(backend.p2pScanOffer).mock.calls[0]?.[0];
  view.unmount();
  expect(scanId).toEqual(expect.any(Number));
  expect(backend.p2pScanCancel).toHaveBeenCalledWith(scanId);
});

it("shows a refused member join and keeps ordinary-sync recovery visible", async () => {
  vi.mocked(backend.p2pJoinMember).mockRejectedValue(new BackendError("not_member"));
  renderMember();
  connect();
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  expect(await screen.findByText(/not a member of this vault/)).toBeTruthy();
  expect(screen.getByText(/If a vault remains after an error/)).toBeTruthy();
  expect(screen.queryByText("Joined Family")).toBeNull();
  expect(backend.p2pMemberJoinStart).toHaveBeenCalledOnce();
});

it("a mismatch invalidates a confirmation still waiting for the other device", async () => {
  let approve: ((value: null) => void) | undefined;
  vi.mocked(backend.p2pJoinConfirm).mockImplementation(
    () =>
      new Promise((resolve) => {
        approve = resolve;
      }),
  );
  renderMember();
  connect();
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  await waitFor(() => expect(approve).toBeTypeOf("function"));
  fireEvent.click(screen.getByRole("button", { name: "Different code" }));
  await act(async () => {
    approve?.(null);
  });
  expect(backend.p2pJoinCancel).toHaveBeenCalledOnce();
  expect(backend.p2pJoinMember).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Pairing offer")).toBeTruthy();
  expect(screen.queryByLabelText("Master password")).toBeNull();
});

it("leaving the member form invalidates an outstanding start reply", async () => {
  let connected: ((value: string) => void) | undefined;
  vi.mocked(backend.p2pMemberJoinStart).mockImplementation(
    () =>
      new Promise((resolve) => {
        connected = resolve;
      }),
  );
  const view = renderMember();
  connect();
  await waitFor(() => expect(connected).toBeTypeOf("function"));
  view.unmount();
  await act(async () => {
    connected?.("482 917");
  });
  expect(backend.p2pJoinCancel).toHaveBeenCalledOnce();
  expect(backend.p2pJoinConfirm).not.toHaveBeenCalled();
  expect(backend.p2pJoinMember).not.toHaveBeenCalled();
});

it("a cancelled confirmation cannot surface a late error in a fresh attempt", async () => {
  let rejectOld: ((error: unknown) => void) | undefined;
  vi.mocked(backend.p2pJoinConfirm).mockImplementationOnce(
    () =>
      new Promise((_, reject) => {
        rejectOld = reject;
      }),
  );
  renderMember();
  connect();
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  await waitFor(() => expect(rejectOld).toBeTypeOf("function"));
  fireEvent.click(screen.getByRole("button", { name: "Different code" }));
  connect();
  expect(await screen.findByRole("button", { name: "Same code" })).toBeTruthy();
  await act(async () => {
    rejectOld?.(new BackendError("pairing_failed"));
  });
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Same code" }));
  expect(await screen.findByText("Joined Family")).toBeTruthy();
  expect(backend.p2pJoinMember).toHaveBeenCalledOnce();
});

it("keeps the typed peer contact in the member flow and requests separate confirmation", async () => {
  renderMember();
  fireEvent.change(screen.getByLabelText("Pairing offer"), {
    target: { value: "1234-abcd-1234-5678" },
  });
  fireEvent.change(screen.getByLabelText("Public peer contact (optional)"), {
    target: { value: "rspeer1-example" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("button", { name: "Same code" })).toBeTruthy();
  expect(backend.p2pMemberJoinStart).toHaveBeenCalledWith("1234-abcd-1234-5678@rspeer1-example");
  expect(backend.p2pJoinConfirm).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Pairing offer")).toBeNull();
});

it("scans an invitation, requires its separate code, and installs it through the member route", async () => {
  const text = `RS-PASS://INVITE/RSPEER1-${"Q".repeat(60)}`;
  vi.mocked(backend.p2pScanOffer).mockResolvedValue({ status: "offer", text });
  vi.mocked(backend.p2pInvitationJoinStart)
    .mockRejectedValueOnce(new BackendError("pairing_failed"))
    .mockResolvedValueOnce("482 917");
  renderMember();
  fireEvent.click(await screen.findByRole("button", { name: "Scan pairing QR code" }));
  const code = await screen.findByLabelText<HTMLInputElement>("One-time invitation code");
  expect(backend.p2pInvitationJoinStart).not.toHaveBeenCalled();

  fireEvent.change(code, { target: { value: "00000000" } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  await waitFor(() =>
    expect(backend.p2pInvitationJoinStart).toHaveBeenCalledWith(text, "00000000"),
  );
  await waitFor(() =>
    expect((screen.getByRole("button", { name: "Connect" }) as HTMLButtonElement).disabled).toBe(
      false,
    ),
  );
  expect(code.value).toBe("");

  fireEvent.change(code, { target: { value: "24681357" } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  expect(await screen.findByText("Joined Family")).toBeTruthy();
  expect(backend.p2pInvitationJoinStart).toHaveBeenLastCalledWith(text, "24681357");
  expect(backend.p2pJoinMember).toHaveBeenCalledOnce();
  expect(backend.p2pMemberJoinStart).not.toHaveBeenCalled();
});
