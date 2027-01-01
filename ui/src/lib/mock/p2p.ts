import { type Backend, BackendError, type P2pPairing } from "../backend";
import { mockQrImage } from "./qr";
import { type MockState, type MockVault, PERSONAL_VAULT_ID } from "./state";
import { syncOf } from "./sync";
import { toVaultSummary } from "./vaults";

type P2pCommands = Pick<
  Backend,
  | "p2pPeers"
  | "p2pAccountOffer"
  | "p2pOffer"
  | "p2pMemberOffer"
  | "p2pInvitationOffer"
  | "p2pInvitationJoinStart"
  | "p2pMemberJoinStart"
  | "p2pJoinMember"
  | "p2pJoinStart"
  | "p2pScanOffer"
  | "p2pScanCancel"
  | "p2pJoinConfirm"
  | "p2pJoinFinish"
  | "p2pJoinVaults"
  | "p2pJoinVault"
  | "p2pJoinCancel"
  | "onP2pPairing"
>;

const OFFER = /^rspair1-[a-z2-7]{20,}$/i;
const MOCK_TYPED = "1234-ABCD-1234-5678";
const INVITATION = /^rs-pass:\/\/invite\/rspeer1-[a-z2-7]{20,}$/i;
const INVITATION_CODE = "24681357";
const MOCK_CONTACT = "rspeer1-example";
/** The code both mock devices show. */
const MOCK_PAIRING_CODE = "482 917";

/**
 * Browser stand-in: an offer gets a "new device" after a moment, whose code the stand-in for
 * the native confirmation dialog approves; joining always works.
 */
export function p2pCommands(state: MockState, onJoin: (secretKey: string) => void): P2pCommands {
  const listeners = new Set<(e: P2pPairing) => void>();
  const emit = (e: P2pPairing) => {
    for (const listener of listeners) listener(e);
  };
  let joining: { stage: "started" | "confirmed"; intent: "device" | "member" } | null = null;
  const offer = async (vault: string) => {
    if (!state.unlocked) throw new BackendError("locked");
    if (!syncOf(state, vault).p2p) throw new BackendError("not_attached");
    const offer_id = crypto.randomUUID();
    const showCode = () => emit({ state: "code", code: MOCK_PAIRING_CODE, offer_id });
    const approve = () => emit({ state: "paired", offer_id });
    // Let browser tests finish inspecting each screen before the mock peer advances.
    if ((globalThis as { rsPassMockManualPairing?: boolean }).rsPassMockManualPairing) {
      globalThis.addEventListener("rs-pass:mock-connect", showCode, { once: true });
      globalThis.addEventListener("rs-pass:mock-approve", approve, { once: true });
    } else {
      setTimeout(showCode, 800);
      setTimeout(approve, 3000);
    }
    return {
      offer_id,
      text: `rspair1-${"q".repeat(60)}`,
      typed_code: MOCK_TYPED,
      peer_contact: MOCK_CONTACT,
      qr: mockQrImage,
      expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
    };
  };
  const start = (text: string, intent: "device" | "member") => {
    if (intent === "member" && !state.unlocked) throw new BackendError("locked");
    if (
      !OFFER.test(text.trim()) &&
      text.trim() !== MOCK_TYPED &&
      text.trim() !== `${MOCK_TYPED}@${MOCK_CONTACT}`
    )
      throw new BackendError("pairing_failed");
    joining = { stage: "started", intent };
    return MOCK_PAIRING_CODE;
  };
  const joinVault = (intent: "device" | "member") => {
    if (joining?.stage !== "confirmed" || joining.intent !== intent)
      throw new BackendError("not_found");
    if (!state.unlocked) throw new BackendError("locked");
    joining = null;
    const vault: MockVault = { id: crypto.randomUUID(), name: "Family", members: [] };
    if (intent === "member") vault.joinedAs = "editor";
    state.vaults.push(vault);
    syncOf(state, vault.id).p2p = { relay: null, mdns: false };
    return toVaultSummary(state, vault);
  };
  return {
    p2pPeers: async (vault) => {
      if (!syncOf(state, vault).p2p) return [];
      return [{ id: "a1".repeat(32), addrs: ["192.168.1.20:41641"] }];
    },
    p2pOffer: offer,
    p2pAccountOffer: offer,
    p2pMemberOffer: async (vault) => {
      const shared = state.vaults.find((v) => v.id === vault);
      if (
        !shared ||
        shared.archived ||
        shared.frozen ||
        (!shared.joinedAs && !shared.members.length)
      ) {
        throw new BackendError("not_member");
      }
      return offer(vault);
    },
    p2pInvitationOffer: async (id, role, password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (state.password !== password) throw new BackendError("wrong_password");
      const vault = state.vaults.find((v) => v.id === id);
      if (
        !vault ||
        vault.archived ||
        vault.frozen ||
        (vault.joinedAs && vault.joinedAs !== "owner")
      )
        throw new BackendError("not_owner");
      const view = await offer(id);
      setTimeout(() => {
        if (state.unlocked) {
          vault.members.push({
            userId: crypto.randomUUID(),
            key: `rsmk1-${"invite".repeat(5)}`,
            role,
            removed: false,
          });
        }
      }, 2400);
      return {
        ...view,
        text: `rs-pass://invite/rspeer1-${"q".repeat(60)}`,
        typed_code: INVITATION_CODE,
        peer_contact: "",
      };
    },
    p2pInvitationJoinStart: async (link, code) => {
      if (!INVITATION.test(link.trim()) || code !== INVITATION_CODE)
        throw new BackendError("pairing_failed");
      return start(MOCK_TYPED, "member");
    },
    p2pJoinStart: async (text) => start(text, "device"),
    p2pScanOffer: async () => ({ status: "unavailable" }),
    p2pScanCancel: async () => null,
    p2pMemberJoinStart: async (text) => start(text, "member"),
    p2pJoinConfirm: async () => {
      if (joining?.stage !== "started") throw new BackendError("not_found");
      joining.stage = "confirmed";
      return null;
    },
    p2pJoinFinish: async (password) => {
      if (joining?.stage !== "confirmed" || joining.intent !== "device")
        throw new BackendError("not_found");
      if (state.password !== null) throw new BackendError("already_initialized");
      if (!password) throw new BackendError("wrong_password");
      joining = null;
      state.password = password;
      onJoin("RP1-MOCKP-2PJOI-NEDKE-YAAAA-AAAAAA");
      syncOf(state, PERSONAL_VAULT_ID).p2p = { relay: null, mdns: false };
      return {
        joined: state.vaults.slice(0, 1).map((v) => toVaultSummary(state, v)),
        present: 0,
        foreign: 0,
        failed: [],
      };
    },
    p2pJoinVaults: async () => ({
      joined: [joinVault("device")],
      present: 0,
      foreign: 0,
      failed: [],
    }),
    p2pJoinVault: async () => joinVault("device"),
    p2pJoinMember: async () => joinVault("member"),
    p2pJoinCancel: async () => {
      joining = null;
      return null;
    },
    onP2pPairing: async (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}
