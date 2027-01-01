import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// After a password fill: that login's vault stays open (the others locked) so a conditional
/// passkey create for it right after sign-in needs no UI (iOS 18). One slot; dropped when
/// taken, after `lifetime` and when the device locks.
final class UpgradeSlot {
  static let shared = UpgradeSlot()
  static let lifetime: TimeInterval = 120
  private let lock = NSLock()
  private var held: (account: UnlockedAccount, record: Record, until: DispatchTime, id: UUID)?
  private var observer: NSObjectProtocol?

  private init() {
    observer = NotificationCenter.default.addObserver(
      forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil,
      queue: nil
    ) { [weak self] _ in self?.drop() }
  }

  func passwordFilled(_ account: UnlockedAccount, upgrade record: Record?) {
    lock.lock()
    defer { lock.unlock() }
    held = nil
    guard let record, (try? account.retainVault(vaultId: record.vaultId)) != nil else { return }
    let until = DispatchTime.now() + Self.lifetime
    let id = UUID()
    held = (account, record, until, id)
    DispatchQueue.main.asyncAfter(deadline: until) { [weak self] in
      self?.drop(id: id)
    }
  }

  func take() -> (UnlockedAccount, Record)? {
    lock.lock()
    defer { lock.unlock() }
    guard let current = held else { return nil }
    held = nil
    return current.until > .now() ? (current.account, current.record) : nil
  }

  private func drop(id: UUID? = nil) {
    lock.lock()
    if id == nil || held?.id == id { held = nil }
    lock.unlock()
  }
}
