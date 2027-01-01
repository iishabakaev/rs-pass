import Foundation

// Host fixture for the actual message adapter. No system credentials or disk access.
enum FfiError: Error { case Invalid, NotFound, NoMatch }
enum Notice: Error { case suggestionsOff, cancelled, noVault, biometricsOff, refresh }
struct Failure: Error { let notice: Notice }
enum Target { case web(url: String) }
enum Kind { case password, strong }
struct Suggestion {
  let vaultId: String, itemId: String, username: String
  let title = "Example"
  let kind = Kind.password
  func context(in rows: [Suggestion]) -> String { "" }
}
struct CredentialSelection {
  let vaultId: String, itemId: String, username: String, fromLocked: Bool
}
struct LoginUpdate { let itemId: String, revision: String }
struct SaveVault { let vaultId: String, name: String, personal: Bool }
struct LoginCheck {
  enum Action { case save, update, none }
  let action: Action, vaultId: String?, itemId: String?, revision: String?, vaults: [SaveVault]
  let title: String? = "Example"
}
struct Code { let code: String }
struct LoginSave { let itemId: String, changed: Bool }
func generatePasswordSuggestion(kind: Kind) throws -> String { throw FfiError.Invalid }
func personalVaultId(dataDir: String) throws -> String? { profile }

let vault = "10000000-0000-4000-8000-000000000001"
let other = "10000000-0000-4000-8000-000000000002"
let item = "20000000-0000-4000-8000-000000000001"
let page = "https://example.test/one"
var profile = vault
var name = "first", stored = "A", revision = "opaque/1"
var reads = 0, writes = 0, reviews = 0, refreshes = 0
var lockedAllowed = true
var onPrompt: (() -> Void)?
var lastSelection: CredentialSelection?

enum Account {
  static func dataDir() throws -> String { "fixture" }
  static func unlock(prompt: String = "") throws -> UnlockedAccount {
    onPrompt?()
    onPrompt = nil
    return UnlockedAccount()
  }
  static func suggestions(for target: Target) throws -> [Suggestion] {
    [Suggestion(vaultId: vault, itemId: item, username: name)]
  }
  static func hasQuickTypeAccess(_ id: String) -> Bool { lockedAllowed && id == vault }
  static func refreshLockedIndex(_ account: UnlockedAccount) { refreshes += 1 }
}

struct UnlockedAccount {
  func personalVaultId() -> String? { profile }
  func suggestions(target: Target) throws -> [Suggestion] { try Account.suggestions(for: target) }
  func oneTimeCodeSuggestions(target: Target) throws -> [Suggestion] { [] }
  func oneTimeCode(selection: CredentialSelection, target: Target) throws -> Code {
    throw FfiError.NotFound
  }
  func login(selection: CredentialSelection, target: Target) throws -> (username: String, password: String) {
    lastSelection = selection
    guard selection.vaultId == vault, selection.itemId == item, selection.username == name
    else { throw FfiError.NoMatch }
    reads += 1
    return (name, stored)
  }
  func loginCheck(url: String, username: String, password: String) throws -> LoginCheck {
    reviews += 1
    if username != name {
      return LoginCheck(action: .save, vaultId: nil, itemId: nil, revision: nil,
        vaults: [SaveVault(vaultId: other, name: "Work", personal: false)])
    }
    return LoginCheck(action: .update, vaultId: vault, itemId: item, revision: revision, vaults: [])
  }
  func loginSave(url: String, username: String, password: String, title: String?,
                 vaultId: String?, update: LoginUpdate?) throws -> LoginSave {
    if let update {
      guard vaultId == vault, update.itemId == item else { throw FfiError.NotFound }
      if stored == password { return LoginSave(itemId: item, changed: false) }
      guard update.revision == revision else { throw FfiError.NotFound }
    } else {
      guard username != name && vaultId == other else { throw FfiError.Invalid }
    }
    stored = password
    writes += 1
    return LoginSave(itemId: item, changed: true)
  }
}

typealias Message = [String: Any]
func call(_ method: String, _ params: Message, error: String? = nil) -> Message {
  let reply = SafariVault.reply(to: ["id": 9, "method": method, "params": params] as Message)
  precondition((reply["error"] as? Message)?["code"] as? String == error)
  return reply["result"] as? Message ?? [:]
}
func offer(_ authenticate: Bool = false) -> String {
  let answer = call("suggest", ["url": page, "authenticate": authenticate])
  let row = (answer["items"] as! [Message])[0]
  let id = row["id"] as! String
  precondition(row["username"] as? String == name && UUID(uuidString: id) != nil)
  precondition(row["password"] == nil && row["totp"] == nil)
  return id
}

// The original extension process has gone away before the selected row returns.
func lostChoice() -> String {
  let process = SafariChoices()
  let rows = [Suggestion(vaultId: vault, itemId: item, username: name)]
  return process.offer(rows, page: page, profile: vault, locked: false)[0]
}
_ = call("fill", ["id": lostChoice(), "url": page], error: "not_found")
precondition(reads == 0)
let stale = offer()
name = "renamed"
_ = call("fill", ["id": stale, "url": page], error: "url_mismatch")
precondition(reads == 0 && lastSelection?.username == "first" && lastSelection?.fromLocked == true)
_ = call("fill", ["id": stale, "url": page], error: "not_found")
_ = call("fill", ["id": "\(vault)/\(item)", "url": page], error: "not_found")
let locked = offer()
_ = call("fill", ["id": locked, "url": page + "/else"], error: "url_mismatch")
lockedAllowed = false
_ = call("fill", ["id": locked, "url": page], error: "locked")
let explicit = offer(true)
stored = "rotated"
precondition(call("fill", ["id": explicit, "url": page])["password"] as? String == "rotated")
precondition(reads == 1 && lastSelection?.fromLocked == false)
let old = offer(true)
onPrompt = { profile = other }
_ = call("fill", ["id": old, "url": page], error: "not_found")
precondition(reads == 1)
profile = vault
let beforeReset = offer(true)
profile = other
_ = call("fill", ["id": beforeReset, "url": page], error: "not_found")
profile = vault

let form: Message = ["url": page, "username": name, "password": "B", "authenticate": true]
func review() -> Message {
  let check = call("login_check", form)
  precondition(check["item_id"] as? String == "\(vault)/\(item)" && check["vault_id"] as? String == vault)
  return form.merging(["item_id": check["item_id"]!, "vault": check["vault_id"]!,
                        "revision": check["revision"]!]) { _, new in new }
}
let first = review()
var wrong = first
wrong["vault"] = other
_ = call("login_save", wrong, error: "not_found")
wrong = first
wrong["revision"] = nil
_ = call("login_save", wrong, error: "not_found")
onPrompt = { stored = "C"; revision = "opaque/2" }
_ = call("login_save", first, error: "not_found")
precondition(stored == "C" && writes == 0 && reviews == 1)
let approved = review()
var partial = approved
partial["item_id"] = nil
_ = call("login_save", partial, error: "invalid_request")
precondition(writes == 0)
precondition(call("login_save", approved)["id"] as? String == item)
precondition(stored == "B" && writes == 1 && reviews == 2 && refreshes == 1)
revision = "opaque/3"
precondition(call("login_save", approved)["id"] as? String == item)
precondition(writes == 1 && refreshes == 1 && reviews == 2)
var create = form
create["username"] = "new"
precondition(call("login_check", create)["action"] as? String == "save")
create["vault"] = other
precondition(call("login_save", create)["id"] as? String == item)
precondition(writes == 2 && refreshes == 2)
let beforeSwitch = review()
onPrompt = { profile = other }
_ = call("login_save", beforeSwitch, error: "not_found")
precondition(writes == 2 && refreshes == 2)
print("Safari selection and confirmation passed")
