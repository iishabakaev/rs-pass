//! Exercise actual `AppKit` view ownership and full-screen policy with both windows off screen.
#[cfg(target_os = "macos")]
#[path = "../src/quick/panel/window.rs"]
mod window;

#[cfg(target_os = "macos")]
fn main() {
    use objc2::{ClassType, MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSPanel, NSView,
        NSWindowCollectionBehavior as Behavior, NSWindowStyleMask,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize};
    use std::{cell::Cell, rc::Rc};

    let mtm = MainThreadMarker::new().expect("AppKit main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let rect = NSRect::new(NSPoint::new(-4096., -4096.), NSSize::new(640., 420.));
    let owner = NSPanel::initWithContentRect_styleMask_backing_defer(
        NSPanel::alloc(mtm),
        rect,
        NSWindowStyleMask::Borderless,
        NSBackingStoreType::Buffered,
        true,
    )
    .into_super();
    let parent = owner.contentView().expect("host's content view");
    let view = NSView::initWithFrame(NSView::alloc(mtm), parent.bounds());
    parent.addSubview(&view);
    let losses = Rc::new(Cell::new(0));
    let observed = losses.clone();
    let panel = window::QuickPanel::new(
        owner.clone(),
        view.clone(),
        move || {
            observed.set(observed.get() + 1);
        },
        mtm,
    )
    .expect("attached view");
    assert!(
        panel
            .styleMask()
            .contains(NSWindowStyleMask::NonactivatingPanel)
    );
    assert!(
        panel
            .collectionBehavior()
            .contains(Behavior::CanJoinAllSpaces | Behavior::FullScreenAuxiliary)
    );
    if objc2::available!(macos = 13.0) {
        assert!(
            panel
                .collectionBehavior()
                .contains(Behavior::CanJoinAllApplications)
        );
    }
    assert!(panel.canBecomeKeyWindow() && !panel.canBecomeMainWindow());
    for size in [NSSize::new(640., 420.), NSSize::new(380., 520.)] {
        owner.setContentSize(size);
        panel.attach_view();
        assert_eq!(view.window().as_deref(), Some(panel.as_super().as_super()));
        assert_eq!(panel.frame(), owner.frame());
        panel.resignKeyWindow();
        let before = losses.get();
        assert!(before > 0);
        panel.dismiss_view();
        panel.resignKeyWindow();
        assert_eq!(losses.get(), before);
        assert_eq!(view.window().as_deref(), Some(&*owner));
        assert_eq!(view.frame(), parent.bounds());
    }
    assert!(!owner.isVisible() && !panel.isVisible());
}

#[cfg(not(target_os = "macos"))]
fn main() {}
