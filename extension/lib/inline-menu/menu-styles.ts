import { THEME_CSS } from "@/lib/page-theme";
import { HOST_RESET_CSS } from "@/lib/page-ui-guard";

/** Shadow-DOM-scoped styles; page CSS cannot reach into the closed root. The highlighted entry is
 * marked like the open row in the app: muted surface and a brand bar at the start. */
export const MENU_CSS = `
${HOST_RESET_CSS}
${THEME_CSS}
.menu {
  position: fixed; z-index: 2147483647;
  overflow-y: auto; margin: 0; padding: 4px; list-style: none; box-sizing: border-box;
  background: var(--background); color: var(--foreground); border: 1px solid var(--border);
  border-radius: 10px; box-shadow: 0 8px 24px rgb(0 0 0 / 0.16);
  font: 13px/1.35 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
.item { padding: 6px 8px; border-radius: 6px; cursor: pointer; }
.item:hover { background: color-mix(in srgb, var(--muted) 60%, transparent); }
.item[aria-selected="true"] { background: var(--muted); box-shadow: inset 2px 0 0 var(--brand); }
.status { position: fixed; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
@media (forced-colors: active) {
  .item[aria-selected="true"] { outline: 2px solid Highlight; outline-offset: -2px; }
}
.title { font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sub {
  color: var(--muted-foreground); font-size: 12px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
`;
