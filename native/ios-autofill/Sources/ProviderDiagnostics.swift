import Foundation
import OSLog

enum ProviderStep: String {
  case appGroup = "APP_GROUP"
  case vaultFiles = "VAULT_FILES"
  case lockedSuggestions = "LOCKED_SUGGESTIONS"
  case suggestions = "SUGGESTIONS"
  case oneTimeCodes = "ONE_TIME_CODES"
  case keychain = "KEYCHAIN"
  case openVaults = "OPEN_VAULTS"
  case fill = "FILL"
  case saveCheck = "SAVE_CHECK"
  case saveLogin = "SAVE_LOGIN"
  case passkeyPlace = "PASSKEY_PLACE"
  case passkeyCreate = "PASSKEY_CREATE"
  case refreshIndex = "REFRESH_INDEX"
}

/// Persist only fixed tokens and an OS status, never an error's description or FFI reason.
enum ProviderDiagnostics {
  private static let log = Logger(subsystem: "dev.rs-pass.autofill", category: "failure")

  @discardableResult
  static func record(_ step: ProviderStep, _ error: Error) -> String? {
    let cause: String
    var status: Int32?
    switch error {
    case KeyError.cancelled: return nil
    case KeyError.invalidated: cause = "INVALIDATED"
    case KeyError.notRecognized: cause = "NOT_RECOGNIZED"
    case KeyError.failed(let code):
      cause = "OS"
      status = code
    case FfiError.WrongKey: cause = "WRONG_KEY"
    case FfiError.NotFound: cause = "NOT_FOUND"
    case FfiError.NoMatch: cause = "NO_MATCH"
    case FfiError.Invalid: cause = "INVALID"
    case FfiError.Storage: cause = "STORAGE"
    default: cause = "OTHER"
    }
    guard let code = autofillFailureCode(
      provider: "IOS", step: step.rawValue, cause: cause, status: status)
    else { return nil }
    log.error("\(code, privacy: .public)")
    // Calling SharedKeys directly avoids recursing when Account.dataDir itself failed.
    guard let dir = try? SharedKeys.appGroupDir().appendingPathComponent("rs-pass").path else {
      return code
    }
    recordAutofillFailure(
      dataDir: dir, provider: "IOS", step: step.rawValue, cause: cause, status: status)
    return code
  }
}
