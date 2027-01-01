import Foundation
import Security
import UIKit

/// Why the extension shows a message instead of credentials; the user fixes it in the app.
enum Notice: Error {
  case noVault
  case suggestionsOff
  case refresh
  case biometricsOff
  case noMatch
  case cancelled
  case failed
  case saveFailed
  case noWritableVault
  case passkeyFailed
  case passkeyExists
  case counterCodeFailed

  var text: String {
    switch self {
    case .noVault: return String(localized: "Set up rs-pass in the app first.")
    case .suggestionsOff: return String(localized: "Unlock to see the matching logins.")
    case .refresh: return String(localized: "Open rs-pass and unlock it to refresh suggestions.")
    case .biometricsOff:
      return String(
        localized: "Open rs-pass and unlock it with your master password to use Face ID here.")
    case .noMatch:
      return String(localized: "This login is no longer in rs-pass or does not match this site.")
    case .cancelled: return String(localized: "Cancelled.")
    case .failed: return String(localized: "rs-pass could not open the vault.")
    case .saveFailed: return String(localized: "rs-pass could not save the login.")
    case .noWritableVault: return String(localized: "No vault in rs-pass you can save to.")
    case .passkeyFailed: return String(localized: "rs-pass could not save the passkey.")
    case .passkeyExists: return String(localized: "rs-pass already has a passkey for this account.")
    case .counterCodeFailed:
      return String(localized: "rs-pass could not fill the HOTP code. The counter may have advanced. No automatic retry was made.")
    }
  }
}

/// A localized notice and its safe code travel with the failed request, never a later request.
struct Failure: Error {
  let notice: Notice
  let code: String?

  static func noted(_ step: ProviderStep, _ error: Error, notice: Notice = .failed) -> Failure {
    Failure(notice: notice, code: ProviderDiagnostics.record(step, error))
  }

  static func text(_ error: Error, fallback: Notice = .failed) -> String {
    if let failure = error as? Failure {
      return failure.code.map { "\(failure.notice.text)\n\n\($0)" } ?? failure.notice.text
    }
    return (error as? Notice ?? fallback).text
  }
}

/// The app's vault files in the App Group container (docs/tech/mobile.md § Layout).
enum Account {
  static func dataDir() throws -> String {
    do {
      return try SharedKeys.appGroupDir().appendingPathComponent("rs-pass").path
    } catch {
      throw Failure.noted(.appGroup, error)
    }
  }

  /// Locked suggestions (index tiers only) for `target`.
  static func suggestions(for target: Target) throws -> [Suggestion] {
    let dir = try dataDir()
    guard try !files(dir).isEmpty else { throw Notice.noVault }
    guard hasLockedIndex(dir), var key = storedSuggestKey() else {
      LockedCache.shared.drop()
      throw Notice.suggestionsOff
    }
    defer { key.resetBytes(in: 0..<key.count) }
    do {
      return try LockedCache.shared.account(dataDir: dir, suggestKey: key).suggestions(
        target: target)
    } catch FfiError.WrongKey {
      throw Failure.noted(.lockedSuggestions, FfiError.WrongKey, notice: .refresh)
    } catch {
      throw Failure.noted(.lockedSuggestions, error)
    }
  }

  /// Suggestions from an unlocked account ("Suggest while locked" off or no locked index yet).
  static func suggestions(_ account: UnlockedAccount, for target: Target) throws -> [Suggestion] {
    do {
      return try account.suggestions(target: target)
    } catch {
      throw Failure.noted(.suggestions, error)
    }
  }

  /// Separate passive TOTP and explicit HOTP entries; listing never consumes a code.
  static func oneTimeCodes(_ account: UnlockedAccount, for target: Target) throws -> [Suggestion] {
    do {
      return try account.oneTimeCodeSuggestions(target: target)
        + account.counterCodeSuggestions(target: target)
    } catch {
      throw Failure.noted(.oneTimeCodes, error)
    }
  }

  /// Face ID → KEK of the personal vault → every vault it opens. Release = lock.
  static func unlock(
    prompt: String = String(localized: "Unlock rs-pass to fill"), active: () -> Bool = { true }
  ) throws -> UnlockedAccount {
    let dir = try dataDir()
    guard let personal = try personalVaultId(dataDir: dir)
    else { throw Notice.noVault }
    // The app's rule and state (14 days without unlock, failures, reminder); this unlock counts.
    do {
      guard try biometricUnlockAllowed(dataDir: dir, vaultId: personal) else {
        throw Notice.biometricsOff
      }
    } catch Notice.biometricsOff {
      throw Notice.biometricsOff
    } catch {
      throw Failure.noted(.openVaults, error, notice: .biometricsOff)
    }
    var kek: Data
    do {
      kek = try loadKek(personal, prompt: prompt, active: active)
    } catch KeyError.cancelled {
      throw Notice.cancelled
    } catch KeyError.invalidated {
      throw Failure.noted(.keychain, KeyError.invalidated, notice: .biometricsOff)
    } catch KeyError.notRecognized {
      // Counts toward the app's limit; cancel and other Keychain errors do not.
      try? biometricUnlockFailed(dataDir: dir, vaultId: personal)
      throw Failure.noted(.keychain, KeyError.notRecognized)
    } catch {
      throw Failure.noted(.keychain, error)
    }
    defer { kek.resetBytes(in: 0..<kek.count) }
    guard active() else { throw Notice.cancelled }
    do {
      guard try biometricUnlockAllowed(dataDir: dir, vaultId: personal) else {
        throw Notice.biometricsOff
      }
      let account = try UnlockedAccount.withKek(dataDir: dir, kek: kek)
      guard account.personalVaultId() == personal else { throw Notice.noVault }
      return account
    } catch let notice as Notice {
      throw notice
    } catch FfiError.WrongKey {
      throw Failure.noted(.openVaults, FfiError.WrongKey, notice: .biometricsOff)
    } catch {
      throw Failure.noted(.openVaults, error)
    }
  }

  /// The sheet becomes interactive some time after `viewDidAppear`; until then the Keychain
  /// refuses the Face ID prompt (`errSecInteractionNotAllowed`). Retried for up to 3 s.
  private static func loadKek(_ vaultId: String, prompt: String, active: () -> Bool) throws -> Data {
    for _ in 0..<12 {
      guard active() else { throw KeyError.cancelled }
      do {
        return try SharedKeys.loadKek(id: vaultId, prompt: prompt)
      } catch KeyError.failed(errSecInteractionNotAllowed) {
        Thread.sleep(forTimeInterval: 0.25)
      }
    }
    guard active() else { throw KeyError.cancelled }
    return try SharedKeys.loadKek(id: vaultId, prompt: prompt)
  }

  /// A stale keyboard entry can outlive the OS identity-store replacement.
  static func hasQuickTypeAccess(_ vaultId: String) -> Bool {
    guard let id = UUID(uuidString: vaultId), let dir = try? dataDir(),
      var key = storedSuggestKey() else { return false }
    defer { key.resetBytes(in: 0..<key.count) }
    let index = URL(fileURLWithPath: dir).appendingPathComponent("locked")
      .appendingPathComponent(id.uuidString.lowercased() + ".index")
    return FileManager.default.fileExists(atPath: index.path)
  }

  /// After a save: re-seal the locked indexes ("Suggest while locked" on), best effort; the
  /// extension reads the suggest key, never creates it.
  static func refreshLockedIndex(_ account: UnlockedAccount) {
    guard let dir = try? dataDir(), hasLockedIndex(dir),
      var key = storedSuggestKey()
    else { return }
    defer { key.resetBytes(in: 0..<key.count) }
    do {
      try account.sealLockedIndex(suggestKey: key)
    } catch {
      ProviderDiagnostics.record(.refreshIndex, error)
    }
  }

  private static func files(_ dir: String) throws -> [VaultFile] {
    do {
      return try vaultFiles(dataDir: dir)
    } catch {
      throw Failure.noted(.vaultFiles, error)
    }
  }

  private static func storedSuggestKey() -> Data? {
    do {
      return try SharedKeys.storedSuggestKey()
    } catch {
      ProviderDiagnostics.record(.keychain, error)
      return nil
    }
  }

  /// `<data dir>/locked/<vault id>.index`, written by the app after unlock.
  private static func hasLockedIndex(_ dir: String) -> Bool {
    let locked = (dir as NSString).appendingPathComponent("locked")
    let names = (try? FileManager.default.contentsOfDirectory(atPath: locked)) ?? []
    return names.contains { $0.hasSuffix(".index") }
  }
}

extension Suggestion {
  /// Only the unlocked view has a vault name (possibly empty) and site.
  func context(in rows: [Suggestion]) -> String {
    guard let vaultName else { return "" }
    var parts = [vaultName, site ?? ""].filter { !$0.isEmpty }
    let peers = rows.filter {
      $0.kind == kind && $0.title == title && $0.username == username &&
        $0.vaultName == vaultName && $0.site == site &&
        ($0.vaultId != vaultId || $0.itemId != itemId)
    }
    if !peers.isEmpty {
      var n = 6
      while peers.contains(where: {
        $0.vaultId.prefix(n) == vaultId.prefix(n) && $0.itemId.prefix(n) == itemId.prefix(n)
      }) { n += 1 }
      parts.append("\(vaultId.prefix(n))/\(itemId.prefix(n))")
    } else if vaultName.isEmpty {
      parts.insert(String(vaultId.prefix(6)), at: 0)
    }
    return parts.joined(separator: " · ")
  }
}

/// One locked view per extension process, reopened only when its files changed. Dropped when
/// protected data becomes unavailable (device locks) and when the suggest key is unreadable, so
/// the decrypted index never outlives the device unlock.
final class LockedCache {
  static let shared = LockedCache()
  private let lock = NSLock()
  private var cached: LockedAccount?
  private var observer: NSObjectProtocol?

  private init() {
    observer = NotificationCenter.default.addObserver(
      forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil,
      queue: nil
    ) { [weak self] _ in self?.drop() }
  }

  func account(dataDir: String, suggestKey: Data) throws -> LockedAccount {
    lock.lock()
    defer { lock.unlock() }
    if let cached, !cached.stale() { return cached }
    cached = nil
    let fresh = try LockedAccount.open(dataDir: dataDir, suggestKey: suggestKey)
    cached = fresh
    return fresh
  }

  func drop() {
    lock.lock()
    cached = nil
    lock.unlock()
  }
}
