import { THEME_CSS } from "./page-theme";
import { HOST_RESET_CSS } from "./page-ui-guard";

/** Shadow-DOM-scoped styles of the in-page prompt; palette from `page-theme.ts`. */
export const PROMPT_CSS = `
${HOST_RESET_CSS}
${THEME_CSS}
.dialog {
  position: fixed; z-index: 2147483647; top: 16px; right: 16px; width: 320px;
  max-width: calc(100vw - 32px); max-height: calc(100dvh - 32px); overflow-y: auto;
  box-sizing: border-box; padding: 14px;
  background: var(--background); color: var(--foreground); border: 1px solid var(--border);
  border-radius: 12px; box-shadow: 0 8px 24px rgb(0 0 0 / 0.16);
  font: 13px/1.4 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
.head { display: flex; align-items: flex-start; gap: 8px; }
.title { flex: 1; margin: 0; font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.note { margin: 6px 0 0; color: var(--muted-foreground); overflow-wrap: anywhere; }
.accounts { display: flex; flex-direction: column; gap: 2px; margin: 10px 0 0; padding: 2px; list-style: none; max-height: 240px; overflow-y: auto; }
.actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; margin-top: 12px; }
button {
  font: inherit; color: inherit; cursor: pointer; border-radius: 8px;
  min-width: 24px; min-height: 24px; border: 1px solid var(--muted-foreground);
  background: transparent; padding: 6px 12px;
}
button:focus-visible { outline: 2px solid var(--ring); outline-offset: 0; }
button:hover { background: var(--muted); }
button.primary { background: var(--primary); color: var(--primary-foreground); border-color: var(--primary); }
button.primary:hover { background: color-mix(in srgb, var(--primary) 80%, var(--background)); }
button.account { width: 100%; text-align: left; border-color: transparent; padding: 6px 8px; }
button.close { border: none; padding: 0 4px; font-size: 18px; line-height: 1; color: var(--muted-foreground); }
.label { display: block; font-weight: 500; overflow-wrap: anywhere; }
.detail { display: block; color: var(--muted-foreground); font-size: 12px; overflow-wrap: anywhere; }
`;
