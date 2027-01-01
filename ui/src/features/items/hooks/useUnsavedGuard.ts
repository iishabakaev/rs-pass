import { useBlocker } from "@tanstack/react-router";
import { useRef } from "react";
import { leavesEditor } from "../types/leave-editor";

/**
 * Holds navigation away from a dirty editor until the user confirms. The draft itself stays in
 * the form; nothing is persisted. Call `allowLeave` before navigating after a successful save.
 */
export function useUnsavedGuard(dirty: boolean) {
  const leaving = useRef(false);
  const blocker = useBlocker({
    shouldBlockFn: ({ current, next }) => !leaving.current && leavesEditor(current, next),
    disabled: !dirty,
    enableBeforeUnload: false,
    withResolver: true,
  });
  return {
    blocker,
    allowLeave: () => {
      leaving.current = true;
    },
  };
}
