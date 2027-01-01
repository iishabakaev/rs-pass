import { t } from "@lingui/core/macro";
import { browser } from "wxt/browser";
import type { ErrorCode } from "@/lib/bridge/protocol";
import { IOS_SAFARI } from "@/lib/ios-safari";
import { PagePrompt, type Prompter } from "@/lib/prompt";
import { watchSubmits } from "./capture";
import {
  isSavePromptReady,
  type LoginSubmitted,
  type SaveAnswer,
  type SavePromptAnswer,
  type SavePromptInfo,
  type SavePromptQuery,
} from "./messages";
import {
  LATER,
  NEVER,
  OPEN_APP,
  RECHECK,
  SAVE,
  SAVE_NEW,
  SAVE_TAG,
  saveView,
  vaultOf,
} from "./prompt-view";

const send = <T>(msg: unknown): Promise<T | undefined> =>
  browser.runtime.sendMessage(msg).catch(() => undefined) as Promise<T | undefined>;

function answerFor(key: string, submission: string): SavePromptAnswer {
  const vault = vaultOf(key);
  if (vault) return { type: "save-prompt-answer", submission, answer: "save", vault };
  const answers: Record<string, SaveAnswer> = {
    [SAVE]: "save",
    [SAVE_NEW]: "save-new",
    [NEVER]: "never",
    [OPEN_APP]: "open-app",
    [RECHECK]: "recheck",
    [LATER]: "dismiss",
  };
  return { type: "save-prompt-answer", submission, answer: answers[key] ?? "dismiss" };
}

/** Show the current submission. Superseded views must never answer for a newer login. */
function asker(prompt: Prompter): () => Promise<void> {
  let queryVersion = 0;
  let showing: SavePromptInfo | null = null;
  return async () => {
    const version = ++queryVersion;
    const query: SavePromptQuery = { type: "save-prompt-query" };
    const info = await send<SavePromptInfo | null>(query);
    if (version !== queryVersion) return;
    if (!info) {
      showing = null;
      prompt.close();
      return;
    }
    if (showing?.submission === info.submission && showing.action === info.action) return;
    showing = info;
    let key = await prompt.ask(saveView(info));
    if (showing !== info) return;
    const separate = key === SAVE_NEW;
    if (separate && info.vaults.length > 1) {
      key = await prompt.ask(saveView({ ...info, action: "save" }));
    }
    if (showing !== info) return;
    showing = null;
    const choice = answerFor(key, info.submission);
    if (separate && choice.answer === "save") choice.answer = "save-new";
    if (choice.answer === "save-new" || (choice.answer === "save" && info.action === "save")) {
      if (info.vaults.length === 1) choice.vault = info.vaults[0]?.id;
    }
    const answer = await send<boolean | { error: ErrorCode }>(choice);
    const error = answer && typeof answer === "object" ? answer.error : undefined;
    if (
      queryVersion === version &&
      choice.answer !== "dismiss" &&
      (IOS_SAFARI ? error && error !== "locked" : answer !== true)
    ) {
      const note =
        IOS_SAFARI && (error === "reauth_required" || error === "not_found")
          ? t`Enable biometric unlock in rs-pass, or save this login in the app.`
          : t`Open rs-pass to check whether the login was saved.`;
      await prompt.ask({
        title: t`rs-pass could not complete the save request.`,
        note,
        actions: [{ key: LATER, label: t`Close`, primary: true }],
      });
    }
  };
}

/** Capture only. An embedded document cannot read or answer the resulting prompt. */
export function watchLoginSubmissions(doc: Document): void {
  watchSubmits(doc, ({ username, password }) => {
    const msg: LoginSubmitted = { type: "login-submitted", username, password };
    void send(msg);
  });
}

/** Save-login prompt in the top document. */
export function startSaveLogin(doc: Document, prompt: Prompter = new PagePrompt(doc, SAVE_TAG)) {
  watchLoginSubmissions(doc);
  const ask = asker(prompt);
  browser.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id === browser.runtime.id && !sender.tab && isSavePromptReady(msg)) void ask();
    return undefined;
  });
  // After a submit that navigated, the prompt continues on the next page.
  void ask();
}
