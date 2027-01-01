import AuthenticationServices

/// Item reference: `ASCredentialIdentity.recordIdentifier` is `<vault id>/<item id>`.
struct Record {
  let vaultId: String
  let itemId: String

  init(vaultId: String, itemId: String) {
    self.vaultId = vaultId
    self.itemId = itemId
  }

  func selection(_ username: String, locked: Bool) -> CredentialSelection {
    CredentialSelection(vaultId: vaultId, itemId: itemId, username: username, fromLocked: locked)
  }

  init?(_ identifier: String?) {
    guard let parts = identifier?.split(separator: "/", omittingEmptySubsequences: false),
      parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
      return nil
    }
    self.init(vaultId: String(parts[0]), itemId: String(parts[1]))
  }
}

/// What the OS asked for with a passkey: RP ID and `clientDataHash` (signed in Rust).
struct PasskeyRequest {
  let rpId: String
  let clientDataHash: Data
  /// Empty: any credential of the RP.
  let allowed: [Data]
}

enum Credential {
  case password(ASPasswordCredential)
  case passkey(ASPasskeyAssertionCredential)
  /// TOTP or an explicitly consumed HOTP (`ASOneTimeCodeCredential`, iOS 18).
  case oneTimeCode(String)
}

/// Secrets leave Rust only here, straight into the OS credential types.
enum Fill {
  private static func checkAccess(_ selection: CredentialSelection) throws {
    if selection.fromLocked && !Account.hasQuickTypeAccess(selection.vaultId) {
      throw Notice.suggestionsOff
    }
  }

  static func password(_ account: UnlockedAccount, _ selection: CredentialSelection, _ target: Target) throws
    -> Credential
  {
    try checkAccess(selection)
    let login = try ffi { try account.login(selection: selection, target: target) }
    return .password(ASPasswordCredential(user: login.username, password: login.password))
  }

  static func confirmedPassword(
    _ account: UnlockedAccount, _ selection: CredentialSelection, _ target: Target, _ origin: String
  ) throws -> Credential {
    let login = try ffi {
      try account.confirmedPassword(
        selection: selection, target: target, origin: origin)
    }
    return .password(ASPasswordCredential(user: login.username, password: login.password))
  }

  static func passkey(
    _ account: UnlockedAccount, _ selection: CredentialSelection, credentialId: Data, _ request: PasskeyRequest
  ) throws -> Credential {
    try checkAccess(selection)
    let a = try ffi {
      try account.passkeyAssertion(
        selection: selection, credentialId: credentialId,
        rpId: request.rpId, clientDataHash: request.clientDataHash, userVerified: true)
    }
    return .passkey(
      ASPasskeyAssertionCredential(
        userHandle: a.userHandle, relyingParty: request.rpId, signature: a.signature,
        clientDataHash: request.clientDataHash, authenticatorData: a.authenticatorData,
        credentialID: a.credentialId))
  }

  static func oneTimeCode(_ account: UnlockedAccount, _ selection: CredentialSelection, _ target: Target) throws
    -> Credential
  {
    try checkAccess(selection)
    let code = try ffi {
      try account.oneTimeCode(selection: selection, target: target)
    }
    return .oneTimeCode(code.code)
  }

  static func quickTypeCode(_ account: UnlockedAccount, _ selection: CredentialSelection, _ domain: String) throws
    -> Credential
  {
    try checkAccess(selection)
    let code = try ffi {
      try account.quicktypeCode(selection: selection, domain: domain)
    }
    return .oneTimeCode(code.code)
  }

  static func counterCode(_ account: UnlockedAccount, _ choice: Suggestion, _ target: Target) throws
    -> Credential
  {
    do {
      let code = try account.consumeCounterCode(choice: choice, target: target)
      return .oneTimeCode(code.code)
    } catch {
      throw Failure.noted(.fill, error, notice: .counterCodeFailed)
    }
  }

  private static func ffi<T>(_ call: () throws -> T) throws -> T {
    do {
      return try call()
    } catch FfiError.NotFound {
      throw Failure.noted(.fill, FfiError.NotFound, notice: .noMatch)
    } catch FfiError.NoMatch {
      throw Failure.noted(.fill, FfiError.NoMatch, notice: .noMatch)
    } catch {
      throw Failure.noted(.fill, error)
    }
  }
}

extension Target {
  /// Web target of the OS request (URL, or bare domain as `https://`).
  static func of(_ services: [ASCredentialServiceIdentifier]) -> Target? {
    let id =
      services.first(where: { $0.type == .URL }) ?? services.first(where: { $0.type == .domain })
    return id.flatMap(of)
  }

  /// nil for an app identifier (iOS 26.2: bundle id, no web domain).
  static func of(_ id: ASCredentialServiceIdentifier) -> Target? {
    switch id.type {
    case .URL: return .web(url: id.identifier)
    case .domain: return .web(url: "https://\(id.identifier)")
    default: return nil
    }
  }
}
