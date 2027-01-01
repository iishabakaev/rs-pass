import { t } from "@lingui/core/macro";
import type { VaultChoice } from "@/lib/bridge/protocol";
import { IOS_SAFARI } from "@/lib/ios-safari";
import type { PromptChoice, PromptView } from "@/lib/prompt";
import type { SavePromptInfo } from "./messages";

/** Host element of the save-login prompt. */
export const SAVE_TAG = "rs-pass-save-login";

export const SAVE = "save";
export const SAVE_NEW = "save-new";
export const NEVER = "never";
export const LATER = "later";
export const RECHECK = "recheck";
export const OPEN_APP = "open-app";
const VAULT_PREFIX = "vault:";

/** Vault id of a "Save to …" choice, else `null`. */
export const vaultOf = (key: string): string | null =>
  key.startsWith(VAULT_PREFIX) ? key.slice(VAULT_PREFIX.length) : null;

/** The desktop's default name, translated like the desktop UI does. */
const vaultName = (v: VaultChoice): string =>
  v.personal && v.name === "Personal" ? t`Personal` : v.name;

export function saveView(info: SavePromptInfo): PromptView {
  if (info.action === "warning") {
    return {
      title: t`rs-pass could not complete the save request.`,
      note: info.manualUrl
        ? t`Set the URL and matching rule in rs-pass.`
        : t`Open rs-pass to check whether the login was saved.`,
      actions: [{ key: LATER, label: t`Close`, primary: true }],
    };
  }
  const later: PromptChoice = { key: LATER, label: t`Not now` };
  const user = info.username || t`(no username)`;
  const frame = info.frame;
  const who = frame ? t`${user} · Form on ${frame.origin} embedded in ${frame.topOrigin}` : user;
  if (info.action === "locked") {
    return {
      title: t`Unlock rs-pass to save this login for ${info.host}`,
      note: who,
      actions: [
        {
          key: OPEN_APP,
          label: IOS_SAFARI ? t`Unlock to review` : t`Unlock in rs-pass`,
          primary: true,
        },
        IOS_SAFARI
          ? { key: NEVER, label: t`Never for this site` }
          : { key: RECHECK, label: t`Try again` },
        later,
      ],
    };
  }
  if (info.action === "update") {
    const title = info.title ?? info.host;
    return {
      title: t`Update the password of “${title}” in rs-pass?`,
      note: t`${who} · the old password stays in the item's history.`,
      actions: [{ key: SAVE, label: t`Update`, primary: true }, later],
    };
  }
  const sole = info.vaults.length === 1 ? info.vaults[0] : undefined;
  const shared = sole && !sole.personal ? vaultName(sole) : undefined;
  if (info.action === "add_site") {
    const title = info.title ?? info.host;
    return {
      title: t`Add ${info.host} to “${title}” in rs-pass?`,
      note: t`${who} · same password as that login.`,
      actions: [
        { key: SAVE, label: t`Add site`, primary: true },
        { key: SAVE_NEW, label: shared ? t`Save as new login in ${shared}` : t`Save as new login` },
        { key: NEVER, label: t`Never for this site` },
        later,
      ],
    };
  }
  const several = info.vaults.length > 1;
  return {
    title: t`Save this login for ${info.host} in rs-pass?`,
    note: who,
    accounts: several
      ? info.vaults.map((v) => ({
          key: `${VAULT_PREFIX}${v.id}`,
          label: t`Save to ${vaultName(v)}`,
        }))
      : [],
    actions: [
      ...(several
        ? []
        : [
            {
              key: SAVE,
              label: sole && shared ? t`Save to ${vaultName(sole)}` : t`Save`,
              primary: true,
            },
          ]),
      { key: NEVER, label: t`Never for this site` },
      later,
    ],
  };
}
