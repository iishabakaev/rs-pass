import AuthenticationServices
import Tauri
import UIKit
import WebKit

struct CopyArgs: Decodable {
  let text: String
  let clearAfterMs: UInt64
}

struct KeyIdArgs: Decodable {
  let id: String
}

struct StoreKeyArgs: Decodable {
  let id: String
  let key: String
}

struct IdentityArg: Decodable {
  let service: String
  let username: String
  let timeCode: Bool?
  let credentialId: [UInt8]?
  let userHandle: [UInt8]?
  let record: String
}

struct IdentitiesArgs: Decodable {
  let identities: [IdentityArg]
}

struct LoadKeyArgs: Decodable {
  let id: String
  let title: String
}

/// Rust-only OS glue of the shell (docs/tech/mobile.md § Tauri plugin `rs-pass`).
class RsPassPlugin: Plugin {
  private let identityLock = NSLock()
  private var identityUpdate = UUID()
  private let cover = PrivacyCover()
  private let diagnosticReport = DiagnosticReport()
  @MainActor private lazy var attachmentFolder = AttachmentFolder()
  @MainActor private lazy var pairingScanner = PairingScanner()
  private var ownChangeCount = -1

  override func load(webview: WKWebView) {
    cover.install()
  }

  @objc public func managedSyncServer(_ invoke: Invoke) {
    let settings = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
    let server = settings?["syncServerUrl"] as? String
    invoke.resolve(server.map { ["url": $0] } ?? [:])
  }

  @objc public func multicastCapability(_ invoke: Invoke) {
    #if targetEnvironment(simulator)
    let enabled = false
    #else
    let enabled = Bundle.main.object(forInfoDictionaryKey: "RsPassMulticast") as? String == "1"
    #endif
    invoke.resolve(["enabled": enabled])
  }

  @objc public func pairingScan(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(PairingScanArgs.self)
    DispatchQueue.main.async {
      self.pairingScanner.start(args, from: self.manager.viewController, invoke: invoke)
    }
  }

  @objc public func pairingScanCancel(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(PairingScanId.self)
    DispatchQueue.main.async {
      self.pairingScanner.cancel(args.scanId)
      invoke.resolve([:])
    }
  }

  @objc public func clipboardCopy(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(CopyArgs.self)
    var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
    if args.clearAfterMs > 0 {
      options[.expirationDate] = Date().addingTimeInterval(Double(args.clearAfterMs) / 1000)
    }
    UIPasteboard.general.setItems([["public.utf8-plain-text": args.text]], options: options)
    ownChangeCount = UIPasteboard.general.changeCount
    invoke.resolve([:])
  }

  @objc public func clipboardClearOwn(_ invoke: Invoke) {
    if UIPasteboard.general.changeCount == ownChangeCount {
      UIPasteboard.general.items = []
    }
    invoke.resolve([:])
  }

  @objc public func attachmentFolderPick(_ invoke: Invoke) {
    DispatchQueue.main.async {
      self.attachmentFolder.pick(from: self.manager.viewController, invoke: invoke)
    }
  }

  @objc public func attachmentFolderClose(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(KeyIdArgs.self)
    DispatchQueue.main.async {
      self.attachmentFolder.close(token: args.id)
      invoke.resolve([:])
    }
  }

  @objc public func diagnosticShare(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(DiagnosticShareArgs.self)
      DispatchQueue.main.async {
        self.diagnosticReport.share(args, from: self.manager.viewController, invoke: invoke)
      }
    } catch {
      invoke.reject("diagnostic share failed")
    }
  }

  @objc public func suggestKey(_ invoke: Invoke) {
    respond(invoke) { ["key": try SharedKeys.suggestKey().base64EncodedString()] }
  }

  @objc public func suggestKeyDelete(_ invoke: Invoke) {
    respond(invoke) {
      SharedKeys.deleteSuggestKey()
      return [:]
    }
  }

  @objc public func biometricStatus(_ invoke: Invoke) {
    invoke.resolve(["available": SharedKeys.biometryAvailable(), "face": SharedKeys.isFaceId()])
  }

  @objc public func biometricStore(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(StoreKeyArgs.self)
    respond(invoke) {
      guard var key = Data(base64Encoded: args.key) else { throw KeyError.failed(-50) }
      defer { key.resetBytes(in: 0..<key.count) }
      try SharedKeys.storeKek(id: args.id, key: key)
      return [:]
    }
  }

  @objc public func biometricLoad(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(LoadKeyArgs.self)
    DispatchQueue.global(qos: .userInitiated).async {
      self.respond(invoke) {
        var key = try SharedKeys.loadKek(id: args.id, prompt: args.title)
        defer { key.resetBytes(in: 0..<key.count) }
        return ["key": key.base64EncodedString()]
      }
    }
  }

  @objc public func biometricDelete(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(KeyIdArgs.self)
    respond(invoke) {
      SharedKeys.deleteKek(id: args.id)
      return [:]
    }
  }

  @objc public func autofillStatus(_ invoke: Invoke) {
    ASCredentialIdentityStore.shared.getState { state in
      invoke.resolve(["supported": true, "enabled": state.isEnabled])
    }
  }

  @objc public func autofillOpenSettings(_ invoke: Invoke) {
    ASSettingsHelper.openCredentialProviderAppSettings { _ in invoke.resolve([:]) }
  }

  @objc public func identitiesReplace(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(IdentitiesArgs.self)
    let identities: [any ASCredentialIdentity] = args.identities.compactMap { entry in
      if let credential = entry.credentialId {
        guard !credential.isEmpty, let handle = entry.userHandle, entry.timeCode != true else {
          return nil
        }
        return ASPasskeyCredentialIdentity(relyingPartyIdentifier: entry.service,
          userName: entry.username, credentialID: Data(credential), userHandle: Data(handle),
          recordIdentifier: entry.record)
      }
      let service = ASCredentialServiceIdentifier(identifier: entry.service, type: .domain)
      if entry.timeCode == true {
        guard #available(iOS 18.0, *) else { return nil }
        return ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: entry.username,
          recordIdentifier: "totp/" + entry.record)
      }
      return ASPasswordCredentialIdentity(serviceIdentifier: service, user: entry.username,
        recordIdentifier: entry.record)
    }
    let update = UUID()
    identityLock.withLock { identityUpdate = update }
    let answer = Self.once(invoke)
    ASCredentialIdentityStore.shared.getState { state in
      self.identityLock.withLock {
        // getState may return after a later update or the five-second timeout.
        guard self.identityUpdate == update && state.isEnabled else { return answer(nil) }
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities) { _, error in
          answer(error)
        }
      }
    }
  }

  @objc public func identitiesClear(_ invoke: Invoke) {
    let answer = Self.once(invoke)
    let update = UUID()
    identityLock.withLock { identityUpdate = update }
    let store = ASCredentialIdentityStore.shared
    store.getState { state in
      self.identityLock.withLock {
        guard self.identityUpdate == update && state.isEnabled else { return answer(nil) }
        store.removeAllCredentialIdentities { ok, error in
          answer(ok ? nil : (error ?? NSError(
            domain: ASCredentialIdentityStoreErrorDomain, code: -1, userInfo: nil
          )))
        }
      }
    }
  }

  /// Answers `invoke` once, at the latest after 5 s: the identity store may never call back (iOS
  /// 27.0 Simulator: its helper service is missing), and Rust waits for the answer on unlock.
  private static func once(_ invoke: Invoke) -> (Error?) -> Void {
    let lock = NSLock()
    var answered = false
    let answer: (Error?) -> Void = { error in
      lock.lock()
      defer { lock.unlock() }
      guard !answered else { return }
      answered = true
      if let error { invoke.reject(error.localizedDescription) } else { invoke.resolve([:]) }
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
      answer(NSError(domain: ASCredentialIdentityStoreErrorDomain, code: -1, userInfo: [
        NSLocalizedDescriptionKey: "credential identity store did not answer"
      ]))
    }
    return answer
  }

  /// The `otpauth://` URL the app was launched with, once (`LaunchUrl`).
  @objc public func launchUrlTake(_ invoke: Invoke) {
    guard let link = PendingActions.shared.takeLink() else { return invoke.resolve([:]) }
    invoke.resolve(["url": link.url.absoluteString, "id": link.id.uuidString,
      "receivedMs": link.receivedMs])
  }

  @objc public func pendingClear(_ invoke: Invoke) {
    let previous = PendingActions.shared.reset()
    if #available(iOS 26.0, *) {
      Task { @MainActor in CredentialExchange.shared.cancelExport(for: previous) }
    }
    invoke.resolve([:])
  }

  @objc public func appGroupDir(_ invoke: Invoke) {
    respond(invoke) { ["path": try SharedKeys.appGroupDir().path] }
  }

  private func respond(_ invoke: Invoke, _ body: () throws -> [String: Any]) {
    do {
      invoke.resolve(try body())
    } catch let error as KeyError {
      let code: String
      switch error {
      case .cancelled: code = "KC:CANCELLED"
      case .invalidated: code = "KC:INVALIDATED"
      case .notRecognized: code = "KC:NOTRECOGNIZED"
      case .failed(let status): code = "KC:FAILED:\(status)"
      }
      invoke.reject("key store failed", code: code)
    } catch {
      invoke.reject("failed")
    }
  }
}

@_cdecl("init_plugin_rs_pass")
func initPlugin() -> Plugin {
  LaunchUrl.install()
  return RsPassPlugin()
}
