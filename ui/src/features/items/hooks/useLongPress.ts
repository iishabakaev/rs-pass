import { type MouseEvent, type PointerEvent, useRef } from "react";

const DELAY_MS = 500;
/** Finger movement that turns the press into a scroll. */
const SLOP_PX = 10;

/**
 * Touch long press (iOS WKWebView fires no `contextmenu` for it). The click that ends a long
 * press is swallowed so the row does not open as well.
 */
export function useLongPress(onLongPress: () => void) {
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const start = useRef<{ x: number; y: number } | null>(null);
  const fired = useRef(false);
  const cancel = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };
  return {
    onPointerDown: (e: PointerEvent) => {
      fired.current = false;
      if (e.pointerType === "mouse") return;
      start.current = { x: e.clientX, y: e.clientY };
      cancel();
      timer.current = setTimeout(() => {
        fired.current = true;
        onLongPress();
      }, DELAY_MS);
    },
    onPointerMove: (e: PointerEvent) => {
      const s = start.current;
      if (s && Math.hypot(e.clientX - s.x, e.clientY - s.y) > SLOP_PX) cancel();
    },
    onPointerUp: cancel,
    onPointerCancel: cancel,
    // The OS menu of a touch long press (Android) would race the timer.
    onContextMenu: (e: MouseEvent) => {
      if (fired.current || timer.current) e.preventDefault();
    },
    /** Call first in the row's click handler; `true` = ignore this click. */
    swallowClick: (e: MouseEvent) => {
      if (!fired.current) return false;
      fired.current = false;
      e.preventDefault();
      return true;
    },
  };
}
