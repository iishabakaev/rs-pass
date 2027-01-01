import type { PageOp } from "../page-messages";

interface PolicyDocument extends Document {
  permissionsPolicy?: { allowsFeature(feature: string): boolean };
  featurePolicy?: { allowsFeature(feature: string): boolean };
}

/** Includes an intervening cross-origin ancestor even if the top document shares our origin. */
function crossOriginAncestor(win: Window): boolean {
  try {
    let frame = win;
    while (frame.parent !== frame) {
      frame = frame.parent;
      if (frame.origin !== win.origin) return true;
    }
    return false;
  } catch {
    return true;
  }
}

export class FramePolicy {
  #win: Window;
  #activation = false;

  constructor(win: Window) {
    this.#win = win;
    // Cross-origin creation consumes one trusted activation in this document.
    const gestures =
      "PointerEvent" in win
        ? ["keydown", "pointerdown", "pointerup"]
        : ["keydown", "mousedown", "touchend"];
    for (const type of gestures) {
      win.addEventListener(
        type,
        (event) => {
          if (!event.isTrusted) return;
          if (event instanceof KeyboardEvent && (event.repeat || event.key === "Escape")) return;
          if (
            typeof PointerEvent !== "undefined" &&
            event instanceof PointerEvent &&
            (type === "pointerdown") !== (event.pointerType === "mouse")
          )
            return;
          this.#activation = true;
        },
        true,
      );
    }
  }

  context(op: PageOp): { cross: boolean } | null {
    const win = this.#win;
    if (!win.isSecureContext || win.origin === "null" || win.origin !== win.location.origin)
      return null;
    const doc = win.document as PolicyDocument;
    const policy = doc.permissionsPolicy ?? doc.featurePolicy;
    if (!policy?.allowsFeature(`publickey-credentials-${op}`)) return null;
    return { cross: crossOriginAncestor(win) };
  }

  begin(op: PageOp): { cross: boolean } | null {
    const context = this.context(op);
    if (context?.cross && op === "create") {
      if (!this.#activation || !this.#win.navigator.userActivation?.isActive) return null;
      this.#activation = false;
    }
    return context;
  }
}
