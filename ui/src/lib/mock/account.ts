import { type Backend, BackendError } from "../backend";
import type { MockState } from "./state";

type AccountCommands = Pick<
  Backend,
  "accountRekeyPrepare" | "accountRekey" | "accountRejoin" | "accountEmergencyKit"
>;

/** Browser stand-in: rekey swaps the Secret Key; re-join checks the new one. */
export function accountCommands(state: MockState, newSecretKey: () => string): AccountCommands {
  let proposed: string | null = null;
  return {
    accountEmergencyKit: async (password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (password !== state.password) throw new BackendError("wrong_password");
      if (!state.secretKey) throw new BackendError("secret_key_required");
      return { account_id: state.vaults[0]?.id ?? "", secret_key: state.secretKey, created: null };
    },
    accountRekeyPrepare: async (password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (password !== state.password) throw new BackendError("wrong_password");
      proposed = newSecretKey();
      return {
        account_id: state.vaults[0]?.id ?? "",
        secret_key: proposed,
        created: new Date().toISOString(),
      };
    },
    accountRekey: async (password, saved, old) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (
        password !== state.password ||
        !saved ||
        saved !== proposed ||
        (old !== null && old !== state.secretKey)
      ) {
        throw new BackendError("wrong_password");
      }
      proposed = null;
      state.secretKey = saved;
      const kit = {
        account_id: state.vaults[0]?.id ?? "",
        secret_key: saved,
        created: new Date().toISOString(),
      };
      const switched = state.vaults.map(({ id, name }) => ({
        vault_id: id,
        name,
        key_store_error: null,
        rotation_error: null,
        sync_errors: [],
      }));
      return { kit, switched, not_rekeyed: [], reopen_error: null };
    },
    accountRejoin: async (password, secretKey) => {
      if (password !== state.password || secretKey.trim().toUpperCase() !== state.secretKey) {
        throw new BackendError("wrong_password");
      }
      state.unlocked = true;
      return { waiting: [], rescued: [], failed: [] };
    },
  };
}
