//! Nonactivating `AppKit` panel. The original webview and its parent stay retained across shows.
#![expect(
    unsafe_code,
    reason = "typed NSPanel subclass and designated initializer"
)]

use objc2::rc::Retained;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_app_kit::{
    NSBackingStoreType, NSFloatingWindowLevel, NSPanel, NSView, NSWindow,
    NSWindowCollectionBehavior as Behavior, NSWindowStyleMask,
};
use std::cell::Cell;

pub(super) struct Contents {
    owner: Retained<NSWindow>,
    parent: Retained<NSView>,
    webview: Retained<NSView>,
    presented: Cell<bool>,
    lost_focus: Box<dyn Fn()>,
}

define_class!(
    // SAFETY: NSPanel supports subclassing. The main-thread-only instance uses NSPanel's
    // designated initializer. Rust ivars are initialized before that call and need no Drop hook.
    #[unsafe(super(NSPanel, NSWindow))]
    #[thread_kind = MainThreadOnly]
    #[name = "RSPassQuickAccessPanel"]
    #[ivars = Contents]
    pub(super) struct QuickPanel;

    impl QuickPanel {
        // SAFETY: these NSWindow overrides have no parameters and return Objective-C BOOL.
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key(&self) -> bool { true }

        // SAFETY: same signature as NSWindow.canBecomeMainWindow.
        #[unsafe(method(canBecomeMainWindow))]
        fn can_become_main(&self) -> bool { false }

        // SAFETY: NSWindow.resignKeyWindow is a main-thread, void method with no arguments.
        #[unsafe(method(resignKeyWindow))]
        fn resign_key(&self) {
            // SAFETY: call NSPanel's implementation on the initialized instance.
            let _: () = unsafe { msg_send![super(self), resignKeyWindow] };
            if self.ivars().presented.get() {
                (self.ivars().lost_focus)();
            }
        }
    }
);

impl QuickPanel {
    pub(super) fn new(
        owner: Retained<NSWindow>,
        webview: Retained<NSView>,
        lost_focus: impl Fn() + 'static,
        mtm: MainThreadMarker,
    ) -> Option<Retained<Self>> {
        // SAFETY: both views are live on AppKit's main thread. Retain the current parent
        // before detaching; only accept views in this owner window.
        let parent = unsafe { webview.superview() }?;
        if webview.window().as_deref() != Some(&owner) {
            return None;
        }
        let contents = Contents {
            owner,
            parent,
            webview,
            presented: Cell::new(false),
            lost_focus: Box::new(lost_focus),
        };
        let frame = contents.owner.frame();
        let this = Self::alloc(mtm).set_ivars(contents);
        // SAFETY: NSPanel's designated initializer receives the SDK's NSRect, style mask,
        // backing-store enum and BOOL in selector order. It consumes this allocated subclass.
        let panel: Retained<Self> = unsafe {
            msg_send![super(this), initWithContentRect: frame,
                styleMask: NSWindowStyleMask::NonactivatingPanel,
                backing: NSBackingStoreType::Buffered, defer: false]
        };
        // SAFETY: objc2 owns the retained panel. Closing must never release that ownership.
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setFloatingPanel(true);
        panel.setHidesOnDeactivate(false);
        panel.setBecomesKeyOnlyIfNeeded(false);
        panel.setExcludedFromWindowsMenu(true);
        panel.setLevel(NSFloatingWindowLevel);
        let mut spaces = Behavior::CanJoinAllSpaces | Behavior::FullScreenAuxiliary;
        if objc2::available!(macos = 13.0) {
            spaces |= Behavior::CanJoinAllApplications;
        }
        panel.setCollectionBehavior(spaces);
        Some(panel)
    }

    pub(super) fn attach_view(&self) -> &NSView {
        let c = self.ivars();
        self.setFrame_display(c.owner.frame(), false);
        if !c.presented.replace(true) {
            c.webview.removeFromSuperview();
            self.setContentView(Some(&c.webview));
        }
        &c.webview
    }

    pub(super) fn dismiss_view(&self) {
        let c = self.ivars();
        if c.presented.replace(false) {
            self.orderOut(None);
            self.setContentView(None);
            c.parent.addSubview(&c.webview);
            c.webview.setFrame(c.parent.bounds());
        }
    }
}
