import Foundation

enum UIApplication {
  static let protectedDataWillBecomeUnavailableNotification = Notification.Name("locked")
}

struct Record {
  let vaultId: String
}

final class UnlockedAccount {
  var writes = 0
  var fails = false
  func retainVault(vaultId: String) throws {
    if fails { throw CocoaError(.fileReadUnknown) }
  }
}

let slot = UpgradeSlot.shared
let a = UnlockedAccount()
let b = UnlockedAccount()
let login = Record(vaultId: "A")

func attemptUpgrade() {
  if let (account, _) = slot.take() { account.writes += 1 }
}

slot.passwordFilled(a, upgrade: login)
slot.passwordFilled(b, upgrade: nil)  // Fill once
attemptUpgrade()
precondition(a.writes == 0 && b.writes == 0)

slot.passwordFilled(a, upgrade: login)
attemptUpgrade()
attemptUpgrade()
precondition(a.writes == 1 && b.writes == 0)

slot.passwordFilled(a, upgrade: login)
b.fails = true
slot.passwordFilled(b, upgrade: login)
attemptUpgrade()
precondition(a.writes == 1 && b.writes == 0)
slot.passwordFilled(a, upgrade: login)
NotificationCenter.default.post(name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
precondition(slot.take() == nil)
