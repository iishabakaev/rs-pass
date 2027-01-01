import Foundation
import LocalAuthentication
import Security

/// Keychain items shared by the app and the AutoFill extension (docs/tech/crypto.md § Mobile
/// device keys). Also compiled into native/ios-autofill.
enum KeyError: Error {
  case cancelled
  case invalidated
  /// Biometry not recognized or locked out: a failed check of the unlock policy.
  case notRecognized
  /// Any other status (e.g. prompt not allowed yet); not a failed check.
  case failed(OSStatus)

  var message: String {
    switch self {
    case .cancelled: return "cancelled"
    case .invalidated: return "invalidated"
    case .notRecognized: return "not recognized"
    case .failed(let status): return "keychain status \(status)"
    }
  }
}

enum SharedKeys {
  static let appGroup = "group.dev.rs-pass"
  private static let suggestService = "dev.rs-pass.suggest"
  private static let kekService = "dev.rs-pass.biometric"

  /// `$(AppIdentifierPrefix)dev.rs-pass.shared` from Info.plist; nil in unsigned builds.
  private static var accessGroup: String? {
    let group = Bundle.main.object(forInfoDictionaryKey: "RsPassKeychainGroup") as? String
    guard let group, !group.isEmpty, !group.contains("$(") else { return nil }
    return group
  }

  static func appGroupDir() throws -> URL {
    guard
      let url = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: appGroup)
    else { throw KeyError.failed(errSecMissingEntitlement) }
    return url
  }

  private static func query(_ service: String, _ account: String) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: false,
      kSecUseDataProtectionKeychain as String: true,
    ]
    if let group = accessGroup { q[kSecAttrAccessGroup as String] = group }
    return q
  }

  /// Device suggest key, created on first use; readable without user presence while unlocked.
  static func suggestKey() throws -> Data {
    if let key = try storedSuggestKey() { return key }
    var key = Data(count: 32)
    let random = key.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    guard random == errSecSuccess else { throw KeyError.failed(random) }
    var add = query(suggestService, "device")
    add[kSecValueData as String] = key
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let added = SecItemAdd(add as CFDictionary, nil)
    guard added == errSecSuccess else { throw KeyError.failed(added) }
    return key
  }

  /// The suggest key if the app created one (the extension never creates it).
  static func storedSuggestKey() throws -> Data? {
    var q = query(suggestService, "device")
    q[kSecReturnData as String] = true
    var out: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &out)
    if status == errSecSuccess, let data = out as? Data { return data }
    guard status == errSecItemNotFound else { throw KeyError.failed(status) }
    return nil
  }

  static func deleteSuggestKey() {
    SecItemDelete(query(suggestService, "device") as CFDictionary)
  }

  static func biometryAvailable() -> Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }

  static func isFaceId() -> Bool {
    let context = LAContext()
    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    return context.biometryType == .faceID
  }

  /// Replaces the KEK item of `id`; reading it later needs the current biometry set.
  static func storeKek(id: String, key: Data) throws {
    deleteKek(id: id)
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error)
    else { throw KeyError.failed(errSecParam) }
    var add = query(kekService, id)
    add[kSecValueData as String] = key
    add[kSecAttrAccessControl as String] = access
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else { throw KeyError.failed(status) }
  }

  /// Shows Face ID / Touch ID. Biometry changed or item gone: `.invalidated`; not recognized
  /// or locked out: `.notRecognized`.
  static func loadKek(id: String, prompt: String) throws -> Data {
    let context = LAContext()
    context.localizedReason = prompt
    var q = query(kekService, id)
    q[kSecReturnData as String] = true
    q[kSecUseAuthenticationContext as String] = context
    var out: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &out)
    switch status {
    case errSecSuccess:
      guard let data = out as? Data, data.count == 32 else { throw KeyError.invalidated }
      return data
    case errSecUserCanceled: throw KeyError.cancelled
    case errSecAuthFailed: throw KeyError.notRecognized
    case errSecItemNotFound: throw KeyError.invalidated
    default: throw KeyError.failed(status)
    }
  }

  static func deleteKek(id: String) {
    SecItemDelete(query(kekService, id) as CFDictionary)
  }
}
