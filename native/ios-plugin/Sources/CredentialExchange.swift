import AuthenticationServices
import Tauri
import UIKit

@available(iOS 26.0, *)
@MainActor
final class CredentialExchange {
  static let shared = CredentialExchange()

  private var changes: Channel?
  private var exportManager: ASCredentialExportManager?
  private var exportProfile: UUID?

  nonisolated static func handles(_ activity: NSUserActivity) -> Bool {
    activity.activityType == ASCredentialExchangeActivity
      || activity.activityType == "ASCredentialExchangeActivityType"
  }

  nonisolated static func accept(_ activity: NSUserActivity) {
    guard handles(activity),
      let token = activity.userInfo?[ASCredentialImportToken] as? UUID
    else { return }
    let revision = PendingActions.shared.accept(token)
    Task { @MainActor in
      guard PendingActions.shared.isCurrent(revision), shared.pending else { return }
      shared.changes?.send([:])
    }
  }

  func listen(_ channel: Channel) {
    changes = channel
    if pending { channel.send([:]) }
  }

  var pending: Bool { PendingActions.shared.hasToken }

  func receive(_ invoke: Invoke, token: UUID, revision: UUID) async {
    guard PendingActions.shared.isCurrent(revision) else { return invoke.resolve([:]) }
    do {
      let credentials = try await ASCredentialImportManager().importCredentials(token: token)
      guard PendingActions.shared.isCurrent(revision) else { return invoke.resolve([:]) }
      var bytes = try JSONEncoder().encode(credentials)
      defer { bytes.resetBytes(in: 0..<bytes.count) }
      guard bytes.count <= 64 * 1024 * 1024 else {
        return invoke.reject("credential transfer is too large")
      }
      invoke.resolve(["cxf": String(decoding: bytes, as: UTF8.self)])
    } catch {
      invoke.reject("credential transfer could not be received")
    }
  }

  func prepareExport(from anchor: UIWindow?, _ invoke: Invoke) async {
    guard exportManager == nil, let anchor else { return invoke.reject("cannot open transfer") }
    let manager = ASCredentialExportManager(presentationAnchor: anchor)
    let profile = PendingActions.shared.currentProfile
    exportManager = manager
    exportProfile = profile
    do {
      let options = try await manager.requestExport()
      guard exportManager === manager, profile == PendingActions.shared.currentProfile else {
        return invoke.reject("cancelled")
      }
      guard options.formatVersion == .v1 else {
        cancelExport()
        return invoke.reject("unsupported credential transfer version")
      }
      invoke.resolve([:])
    } catch {
      if exportManager === manager { cancelExport() }
      let nsError = error as NSError
      if error is CancellationError || (error as? ASAuthorizationError)?.code == .canceled
        || (error as? ASExtensionError)?.code == .userCanceled
        || (nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError)
      {
        invoke.reject("cancelled")
      } else {
        invoke.reject("credential export selection failed")
      }
    }
  }

  func cancelExport(for profile: UUID? = nil) {
    if let profile, profile != exportProfile { return }
    exportManager = nil
    exportProfile = nil
  }

  func send(_ args: CredentialExchangeData, _ invoke: Invoke) async {
    guard let manager = exportManager, exportProfile == PendingActions.shared.currentProfile else {
      return invoke.reject("credential export was not prepared")
    }
    defer { if exportManager === manager { cancelExport() } }
    do {
      var bytes = Data(args.cxf.utf8)
      defer { bytes.resetBytes(in: 0..<bytes.count) }
      let credentials = try JSONDecoder().decode(ASExportedCredentialData.self, from: bytes)
      try await manager.exportCredentials(credentials)
      invoke.resolve([:])
    } catch {
      invoke.reject("credential export failed")
    }
  }
}

struct CredentialExchangeData: Decodable {
  let cxf: String
}

struct CredentialExchangeChannel: Decodable {
  let channel: Channel
}

extension RsPassPlugin {
  @objc public func credentialExchangeStatus(_ invoke: Invoke) {
    Task { @MainActor in
      if #available(iOS 26.0, *) {
        invoke.resolve(["supported": true, "pending": CredentialExchange.shared.pending])
      } else {
        invoke.resolve(["supported": false, "pending": false])
      }
    }
  }

  @objc public func credentialExchangeListen(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(CredentialExchangeChannel.self)
    Task { @MainActor in
      if #available(iOS 26.0, *) { CredentialExchange.shared.listen(args.channel) }
      invoke.resolve([:])
    }
  }

  @objc public func credentialExchangeReceive(_ invoke: Invoke) {
    guard #available(iOS 26.0, *) else { return invoke.reject("transfer unavailable") }
    // Claim on the plugin queue so a delayed MainActor job cannot take a later token.
    guard let (token, revision) = PendingActions.shared.takeToken() else {
      return invoke.resolve([:])
    }
    Task { @MainActor in
      await CredentialExchange.shared.receive(invoke, token: token, revision: revision)
    }
  }

  @objc public func credentialExchangePrepare(_ invoke: Invoke) {
    let profile = PendingActions.shared.currentProfile
    Task { @MainActor in
      guard #available(iOS 26.0, *) else { return invoke.reject("transfer unavailable") }
      guard profile == PendingActions.shared.currentProfile else { return invoke.reject("cancelled") }
      await CredentialExchange.shared.prepareExport(from: manager.viewController?.view.window, invoke)
    }
  }

  @objc public func credentialExchangeCancel(_ invoke: Invoke) {
    let profile = PendingActions.shared.currentProfile
    Task { @MainActor in
      if #available(iOS 26.0, *) { CredentialExchange.shared.cancelExport(for: profile) }
      invoke.resolve([:])
    }
  }

  @objc public func credentialExchangeSend(_ invoke: Invoke) throws {
    let profile = PendingActions.shared.currentProfile
    let args = try invoke.parseArgs(CredentialExchangeData.self)
    Task { @MainActor in
      guard #available(iOS 26.0, *) else { return invoke.reject("transfer unavailable") }
      guard profile == PendingActions.shared.currentProfile else { return invoke.reject("cancelled") }
      await CredentialExchange.shared.send(args, invoke)
    }
  }
}
