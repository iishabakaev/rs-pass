import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// One request owns its unlocked account. No key or authorization survives the reply.
enum SafariVault {
  private static let authentication = NSLock()
  private static let choices = SafariChoices()

  static func reply(to message: Any?) -> [String: Any] {
    guard let request = message as? [String: Any], let id = request["id"] as? Int else {
      return ["error": ["code": "invalid_request"]]
    }
    guard let method = request["method"] as? String,
      let params = request["params"] as? [String: Any]
    else { return ["id": id, "error": ["code": "invalid_request"]] }
    do {
      return ["id": id, "result": try run(method, params)]
    } catch {
      return ["id": id, "error": ["code": code(error)]]
    }
  }

  private static func run(_ method: String, _ params: [String: Any]) throws -> Any {
    switch method {
    case "status":
      _ = try currentProfile()
      return ["version": 2, "paired": true, "unlocked": false] as [String: Any]
    case "suggest":
      let page = try url(params)
      let target = Target.web(url: page)
      let profile = try currentProfile()
      if params["authenticate"] as? Bool == true {
        return try withAccount { account in
          guard account.personalVaultId() == profile else { throw FfiError.NotFound }
          let codes = Set(try account.oneTimeCodeSuggestions(target: target).map(itemKey))
          return try suggestions(
            account.suggestions(target: target), codes: codes, unlocked: true, profile: profile, page: page)
        }
      }
      let rows = try Account.suggestions(for: target)
      return try suggestions(rows, codes: [], unlocked: false, profile: profile, page: page)
    case "fill":
      return try fill(params)
    case "generate":
      guard params["copy"] as? Bool != true else { throw RequestError.unsupported }
      return ["password": try generatePasswordSuggestion(kind: .strong)]
    case "login_check":
      return try checkLogin(params)
    case "login_save":
      return try saveLogin(params)
    default:
      throw RequestError.unsupported
    }
  }

  private static func fill(_ params: [String: Any]) throws -> [String: Any] {
    guard params["add_site"] as? Bool != true else { throw RequestError.unsupported }
    let page = try url(params)
    let target = Target.web(url: page)
    guard let id = params["id"] as? String else { throw RequestError.invalid }
    let choice = try choices.take(id, page: page)
    guard try currentProfile() == choice.profile else { throw FfiError.NotFound }
    return try withAccount { account in
      guard account.personalVaultId() == choice.profile else { throw FfiError.NotFound }
      let selection = choice.selection
      if selection.fromLocked && !Account.hasQuickTypeAccess(selection.vaultId) {
        throw Notice.suggestionsOff
      }
      let login = try account.login(selection: selection, target: target)
      let code = try? account.oneTimeCode(selection: selection, target: target)
      return [
        "username": nullable(login.username.isEmpty ? nil : login.username),
        "password": nullable(login.password.isEmpty ? nil : login.password),
        "totp": nullable(code?.code),
      ]
    }
  }

  private static func checkLogin(_ params: [String: Any]) throws -> [String: Any] {
    let profile = try currentProfile()
    guard params["authenticate"] as? Bool == true else { throw RequestError.locked }
    let (url, username, password) = try submittedLogin(params)
    let check = try withAccount(prompt: saveReason) { account in
      guard account.personalVaultId() == profile else { throw FfiError.NotFound }
      return try account.loginCheck(url: url, username: username, password: password)
    }
    let update = check.vaultId.flatMap { vault in check.itemId.map { "\(vault)/\($0)" } }
    let action: String
    switch check.action {
    case .save: action = check.vaults.isEmpty ? "none" : "save"
    case .update:
      guard update != nil, let revision = check.revision, !revision.isEmpty else { throw FfiError.NotFound }
      action = "update"
    case .none: action = "none"
    }
    return [
      "action": action, "item_id": nullable(update), "title": nullable(check.title),
      "vault_id": nullable(check.vaultId), "revision": nullable(check.revision),
      "vaults": check.vaults.map {
        ["id": $0.vaultId, "name": $0.name.isEmpty && $0.personal ? "Personal" : $0.name,
          "personal": $0.personal] as [String: Any]
      },
    ]
  }

  private static func saveLogin(_ params: [String: Any]) throws -> [String: String] {
    let (url, username, password) = try submittedLogin(params)
    guard params["add_site"] as? Bool != true else { throw RequestError.unsupported }
    guard let destination = params["vault"] as? String, UUID(uuidString: destination) != nil
    else { throw RequestError.invalid }
    let update: LoginUpdate?
    if let raw = params["item_id"] {
      let (vault, item) = try itemIds(raw)
      guard destination == vault, let revision = params["revision"] as? String,
        !revision.isEmpty, params["save_new"] as? Bool != true else { throw FfiError.NotFound }
      update = LoginUpdate(itemId: item, revision: revision)
    } else {
      guard params["revision"] == nil else { throw RequestError.invalid }
      update = nil
    }
    let profile = try currentProfile()
    return try withAccount(prompt: saveReason) { account in
      guard account.personalVaultId() == profile else { throw FfiError.NotFound }
      let saved = try account.loginSave(
        url: url, username: username, password: password, title: nil,
        vaultId: destination, update: update)
      if saved.changed { Account.refreshLockedIndex(account) }
      return ["id": saved.itemId]
    }
  }

  private static func withAccount<T>(
    prompt: String? = nil, _ run: (UnlockedAccount) throws -> T
  ) throws -> T {
    guard authentication.try() else { throw RequestError.locked }
    defer { authentication.unlock() }
    return try run(prompt.map { try Account.unlock(prompt: $0) } ?? Account.unlock())
  }

  private static var saveReason: String {
    String(localized: "Unlock rs-pass to save the login")
  }

  private static func currentProfile() throws -> String {
    guard let id = try personalVaultId(dataDir: Account.dataDir()), !id.isEmpty else { throw Notice.noVault }
    return id
  }

  private static func suggestions(
    _ rows: [Suggestion], codes: Set<String>, unlocked: Bool, profile: String, page: String
  ) throws -> [String: Any] {
    guard try currentProfile() == profile else { throw FfiError.NotFound }
    let passwords = rows.filter { $0.kind == .password }
    let ids = choices.offer(passwords, page: page, profile: profile, locked: !unlocked)
    let items: [[String: Any]] = zip(ids, passwords).map { id, row in
      let title = [row.title, row.context(in: passwords)].filter { !$0.isEmpty }.joined(separator: " · ")
      return [
        "id": id, "title": title, "username": nullable(row.username),
        "kind": "login", "has_password": true, "has_totp": codes.contains(itemKey(row)),
        // Matching is already filtered by FFI for the requested page.
        "match": "exact",
      ]
    }
    return ["unlocked": unlocked, "items": items]
  }

  private static func itemKey(_ row: Suggestion) -> String { "\(row.vaultId)/\(row.itemId)" }

  private static func itemIds(_ raw: Any?) throws -> (String, String) {
    let parts = (raw as? String)?.split(separator: "/", omittingEmptySubsequences: false)
    guard let parts, parts.count == 2, UUID(uuidString: String(parts[0])) != nil,
      UUID(uuidString: String(parts[1])) != nil
    else { throw RequestError.invalid }
    return (String(parts[0]), String(parts[1]))
  }

  private static func submittedLogin(_ params: [String: Any]) throws -> (String, String, String) {
    guard let username = params["username"] as? String, username.utf8.count <= 4096,
      let password = params["password"] as? String, !password.isEmpty, password.utf8.count <= 16384
    else { throw RequestError.invalid }
    return (try url(params), username, password)
  }

  private static func url(_ params: [String: Any]) throws -> String {
    guard let raw = params["url"] as? String, raw.utf8.count <= 32768,
      let url = URLComponents(string: raw), ["http", "https"].contains(url.scheme),
      url.host?.isEmpty == false, url.user == nil, url.password == nil
    else { throw RequestError.invalid }
    return raw
  }

  private static func nullable(_ s: String?) -> Any {
    if let s { return s }
    return NSNull()
  }

  private enum RequestError: Error { case invalid, locked, unsupported }

  private static func code(_ error: Error) -> String {
    switch error {
    case RequestError.invalid, FfiError.Invalid: return "invalid_request"
    case RequestError.unsupported: return "denied"
    case RequestError.locked, Notice.suggestionsOff, Notice.cancelled:
      return "locked"
    case Notice.noVault, FfiError.NotFound: return "not_found"
    case Notice.biometricsOff, Notice.refresh: return "reauth_required"
    case FfiError.NoMatch: return "url_mismatch"
    case let failure as Failure: return code(failure.notice)
    default: return "internal"
    }
  }
}

/// Opaque IDs bind the displayed name to one page and profile across extension messages.
/// Expiry, device lock and process loss all require another selection.
final class SafariChoices {
  struct Choice {
    let profile: String
    let page: String
    let selection: CredentialSelection
  }
  private let lock = NSLock()
  private var batches: [(until: DispatchTime, choices: [String: Choice])] = []
  private var observer: NSObjectProtocol?

  init() {
    #if canImport(UIKit)
    observer = NotificationCenter.default.addObserver(
      forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: nil
    ) { [weak self] _ in self?.clear() }
    #endif
  }

  func offer(_ rows: [Suggestion], page: String, profile: String, locked: Bool) -> [String] {
    guard !rows.isEmpty else { return [] }
    let ids = rows.map { _ in UUID().uuidString }
    let choices = Dictionary(uniqueKeysWithValues: zip(ids, rows).map { id, row in
      let selection = CredentialSelection(
        vaultId: row.vaultId, itemId: row.itemId, username: row.username, fromLocked: locked)
      return (id, Choice(profile: profile, page: page, selection: selection))
    })
    let until = DispatchTime.now() + 120
    lock.lock()
    batches.append((until, choices))
    if batches.count > 16 { batches.removeFirst() }
    lock.unlock()
    DispatchQueue.global().asyncAfter(deadline: until) { [weak self] in self?.clear(expiredOnly: true) }
    return ids
  }

  func take(_ id: String, page: String) throws -> Choice {
    lock.lock()
    defer { lock.unlock() }
    for i in batches.indices where batches[i].until > .now() {
      guard let choice = batches[i].choices[id] else { continue }
      guard choice.page.utf8.elementsEqual(page.utf8) else { throw FfiError.NoMatch }
      batches[i].choices[id] = nil
      return choice
    }
    throw FfiError.NotFound
  }

  func clear(expiredOnly: Bool = false) {
    lock.lock()
    batches.removeAll { !expiredOnly || $0.until <= .now() }
    lock.unlock()
  }
}
