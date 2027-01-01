import UIKit

/// Covers the window in the app switcher snapshot and while the screen is recorded or
/// mirrored (docs/product/mobile.md § Security).
final class PrivacyCover {
  private var view: UIView?

  func install() {
    let center = NotificationCenter.default
    center.addObserver(
      forName: UIApplication.willResignActiveNotification, object: nil, queue: .main
    ) { [weak self] _ in self?.show() }
    center.addObserver(
      forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
    ) { [weak self] _ in self?.update() }
    center.addObserver(
      forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main
    ) { [weak self] _ in self?.update() }
  }

  private var window: UIWindow? {
    UIApplication.shared.connectedScenes
      .compactMap { ($0 as? UIWindowScene)?.windows.first { $0.isKeyWindow } }
      .first
  }

  private func show() {
    guard view == nil, let window else { return }
    let cover = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
    cover.frame = window.bounds
    cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    window.addSubview(cover)
    view = cover
  }

  private func update() {
    if window?.screen.isCaptured == true {
      show()
    } else {
      view?.removeFromSuperview()
      view = nil
    }
  }
}
