import AuthenticationServices
import UIKit

/// AutoFill credential provider (docs/tech/mobile.md § Autofill providers): list from the locked
/// index, Face ID → KEK → secret from Rust → OS credential. No master password here.
final class CredentialProviderViewController: ASCredentialProviderViewController {
  let list = CredentialList(style: .insetGrouped)
  private var target: Target?
  private var lockedProfile: String?
  private var passkey: PasskeyRequest?
  /// One-time code list (iOS 18): TOTP and explicit HOTP, only after Face ID.
  private var oneTimeCodes = false
  var listRequest: CredentialListRequest?
  var protectedDataObserver: NSObjectProtocol?
  /// Held after "Unlock with Face ID" (or for a save) so the next step needs no second
  /// prompt; nil = locked.
  var unlocked: UnlockedAccount?
  let work = DispatchQueue(label: "dev.rs-pass.autofill")
  /// Face ID waits for the sheet: before it is on screen the Keychain refuses the prompt
  /// (QuickType pick and save offer start before `viewDidAppear`; `Account.unlock` retries
  /// until it is interactive).
  private var onAppear: (() -> Void)?

  deinit {
    listRequest?.cancel()
    if let protectedDataObserver { NotificationCenter.default.removeObserver(protectedDataObserver) }
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    let nav = UINavigationController(rootViewController: list)
    addChild(nav)
    nav.view.frame = view.bounds
    nav.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.addSubview(nav.view)
    nav.didMove(toParent: self)
  }

  override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    let run = onAppear
    onAppear = nil
    run?()
  }

  override func viewDidDisappear(_ animated: Bool) {
    super.viewDidDisappear(animated)
    if listRequest != nil,
      presentedViewController == nil || isBeingDismissed || parent?.isBeingDismissed == true
    {
      endList()
    }
  }

  private func whenVisible(_ run: @escaping () -> Void) {
    guard let request = listRequest, request.isListing else { return }
    if viewIfLoaded?.window != nil { run() } else {
      onAppear = { [weak self] in
        guard self?.listRequest === request, request.isListing else { return }
        run()
      }
    }
  }

  // MARK: List (user opened rs-pass from the AutoFill sheet)

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    load(Target.of(serviceIdentifiers), passkey: nil)
  }

  override func prepareCredentialList(
    for serviceIdentifiers: [ASCredentialServiceIdentifier],
    requestParameters: ASPasskeyCredentialRequestParameters
  ) {
    let request = PasskeyRequest(
      rpId: requestParameters.relyingPartyIdentifier,
      clientDataHash: requestParameters.clientDataHash,
      allowed: requestParameters.allowedCredentials)
    load(Target.of(serviceIdentifiers) ?? .web(url: "https://\(request.rpId)"), passkey: request)
  }

  /// The index tier does not say which logins hold an OTP: Face ID first, then the list.
  @available(iOS 18.0, *)
  override func prepareOneTimeCodeCredentialList(
    for serviceIdentifiers: [ASCredentialServiceIdentifier]
  ) {
    beginList()
    oneTimeCodes = true
    target = Target.of(serviceIdentifiers)
    guard let target else { return list.show(message: Notice.noMatch.text) }
    offerUnlock(target)
  }

  private func beginList() {
    endList()
    let request = CredentialListRequest()
    listRequest = request
    list.onCancel = { [weak self] in
      guard self?.listRequest === request else { return }
      self?.cancel(.userCanceled)
    }
    list.onPick = { [weak self] choice in
      guard self?.listRequest === request, request.isListing else { return }
      self?.pick(choice)
    }
    protectedDataObserver = NotificationCenter.default.addObserver(
      forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: nil
    ) { [weak self] _ in
      guard request.cancel() else { return }
      DispatchQueue.main.async {
        guard let self, self.listRequest === request else { return }
        self.reportCancellation(.userCanceled)
      }
    }
  }

  func endList() {
    guard let request = listRequest else { return }
    request.cancel()
    listRequest = nil
    onAppear = nil
    unlocked = nil
    target = nil
    lockedProfile = nil
    passkey = nil
    oneTimeCodes = false
    list.onCancel = nil
    list.onPick = nil
    presentedViewController?.dismiss(animated: false)
    if list.isViewLoaded {
      list.show(message: "")
      list.busy = false
    }
    if let protectedDataObserver {
      NotificationCenter.default.removeObserver(protectedDataObserver)
      self.protectedDataObserver = nil
    }
  }

  private func load(_ target: Target?, passkey: PasskeyRequest?) {
    beginList()
    guard let request = listRequest else { return }
    oneTimeCodes = false
    self.target = target
    self.passkey = passkey
    guard let target else { return list.show(message: Notice.noMatch.text) }
    list.busy = true
    work.async { [self] in
      let result = Result { () -> (String, [Suggestion]) in
        let dir = try Account.dataDir()
        guard let profile = try personalVaultId(dataDir: dir) else { throw Notice.noVault }
        let rows = try Account.suggestions(for: target)
        guard try personalVaultId(dataDir: dir) == profile else { throw Notice.noVault }
        return (profile, rows)
      }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing else { return }
        self.list.busy = false
        switch result {
        case .success(let (profile, all)):
          self.lockedProfile = profile
          self.list.show(all.filter { self.offered($0) }, unlockSearch: { [weak self] in
            guard self?.listRequest === request, request.isListing else { return }
            self?.unlockList(target)
          })
        case .failure(Notice.suggestionsOff): self.offerUnlock(target)
        case .failure(let error): self.list.show(message: Failure.text(error, fallback: .failed))
        }
      }
    }
  }

  /// No locked index ("Suggest while locked" off, or not sealed yet): Face ID, then the list.
  private func offerUnlock(_ target: Target) {
    guard let request = listRequest else { return }
    let unlock = String(localized: "Unlock with Face ID")
    list.show(message: Notice.suggestionsOff.text, action: (unlock, { [weak self] in
      guard self?.listRequest === request, request.isListing else { return }
      self?.unlockList(target)
    }))
  }

  private func unlockList(_ target: Target) {
    guard let request = listRequest, request.isListing, !list.busy else { return }
    let isCodeList = oneTimeCodes
    let profile = lockedProfile
    list.busy = true
    work.async { [self] in
      let result = Result { () -> (UnlockedAccount, [Suggestion]) in
        if !request.isListing { throw Notice.cancelled }
        let account = try Account.unlock(active: { request.isListing })
        if let profile, account.personalVaultId() != profile { throw Notice.noVault }
        guard request.isListing else { throw Notice.cancelled }
        let all =
          isCodeList
          ? try Account.oneTimeCodes(account, for: target)
          : try Account.suggestions(account, for: target)
        return (account, all)
      }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing else { return }
        self.list.busy = false
        switch result {
        case .success(let (account, all)):
          self.unlocked = account
          if isCodeList {
            self.list.show(
              all, empty: String(localized: "No login with a one-time code for this site in rs-pass."),
              otherCodes: { [weak self] in
                guard self?.listRequest === request, request.isListing else { return }
                self?.otherCounterCodes(target)
              })
          } else {
            self.list.busy = true
            self.searchPasswords("", matches: all.filter { self.offered($0) })
          }
        case .failure(Notice.cancelled): self.offerUnlock(target)
        case .failure(let error): self.list.show(message: Failure.text(error, fallback: .failed))
        }
      }
    }
  }

  /// Passkeys only for a passkey request, and only the allowed credentials if the RP named any.
  private func offered(_ s: Suggestion) -> Bool {
    guard s.kind == .passkey else { return true }
    guard let passkey, s.rpId == passkey.rpId else { return false }
    return passkey.allowed.isEmpty || passkey.allowed.contains(s.credentialId)
  }

  private func pick(_ s: Suggestion) {
    let record = Record(vaultId: s.vaultId, itemId: s.itemId)
    let selection = record.selection(s.username, locked: unlocked == nil)
    switch s.kind {
    case .username: return
    case .password:
      guard let target else { return }
      if let unlocked {
        pickPassword(selection, target, unlocked)
      } else {
        complete(upgrade: record) { try Fill.password($0, selection, target) }
      }
    case .passkey:
      guard let passkey else { return }
      complete { try Fill.passkey($0, selection, credentialId: s.credentialId, passkey) }
    case .oneTimeCode:
      guard let target else { return }
      complete { try Fill.oneTimeCode($0, selection, target) }
    case .counterCode:
      guard let target else { return }
      confirmCounterCode(s, target)
    }
  }

  // MARK: QuickType bar (identity from ASCredentialIdentityStore)

  override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
    beginList()
    cancel(.userInteractionRequired)  // Face ID always shows (docs/tech/mobile.md)
  }

  override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
    beginList()
    if let request = credentialRequest as? ASPasskeyCredentialRequest,
      let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
      let record = Record(identity.recordIdentifier)
    {
      let passkey = PasskeyRequest(
        rpId: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash, allowed: [])
      let selection = record.selection(identity.userName, locked: true)
      complete { try Fill.passkey($0, selection, credentialId: identity.credentialID, passkey) }
    } else if let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity,
      let record = Record(identity.recordIdentifier),
      let target = Target.of([identity.serviceIdentifier])
    {
      let selection = record.selection(identity.user, locked: true)
      complete(upgrade: record) { try Fill.password($0, selection, target) }
    } else if #available(iOS 18.0, *),
      let identity = credentialRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
      let id = identity.recordIdentifier, id.hasPrefix("totp/"),
      let record = Record(String(id.dropFirst(5))),
      identity.serviceIdentifier.type == .domain
    {
      let selection = record.selection(identity.label, locked: true)
      complete { try Fill.quickTypeCode($0, selection, identity.serviceIdentifier.identifier) }
    } else {
      cancel(.credentialIdentityNotFound)
    }
  }

  // MARK: New passkey (Register.swift)

  override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
    beginList()
    list.busy = true
    whenVisible { [weak self] in self?.startRegistration(registrationRequest) }
  }

  @available(iOS 18.0, *)
  override func performWithoutUserInteractionIfPossible(
    passkeyRegistration registrationRequest: ASPasskeyCredentialRequest
  ) {
    beginList()
    upgrade(registrationRequest)
  }

  // MARK: Password suggestions and save offer (iOS 26.2)

  @available(iOS 26.2, *)
  override func performWithoutUserInteraction(generatePasswordsRequest request: ASGeneratePasswordsRequest) {
    beginList()
    let rules = [request.passwordFieldPasswordRules, request.confirmPasswordFieldPasswordRules,
                 request.passwordRulesFromQuirks]
    let descriptors = rules.compactMap { $0 }.filter { !$0.isEmpty }
    do {
      let suggestions: [ASGeneratedPassword]
      if descriptors.isEmpty {
        suggestions = [
          ASGeneratedPassword(kind: .strong, value: try generatePasswordSuggestion(kind: .strong)),
          ASGeneratedPassword(kind: .alphanumeric, value: try generatePasswordSuggestion(kind: .alphanumeric)),
          ASGeneratedPassword(kind: .passphrase, value: try generatePasswordSuggestion(kind: .passphrase)),
        ]
      } else {
        suggestions = try generateSitePasswordSuggestions(descriptors: descriptors).map { suggestion in
          let kind: ASGeneratedPassword.Kind
          switch suggestion.kind {
          case .strong: kind = .strong
          case .alphanumeric: kind = .alphanumeric
          case .passphrase: kind = .passphrase
          }
          return ASGeneratedPassword(kind: kind, value: suggestion.value)
        }
      }
      guard !suggestions.isEmpty else { cancel(.failed); return }
      guard listRequest?.finishSelection() == true else { return }
      endList()
      extensionContext.completeGeneratePasswordRequest(results: suggestions, completionHandler: nil)
    } catch {
      cancel(.failed)
    }
  }

  @available(iOS 26.2, *)
  override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
    beginList()
    // Saving needs Face ID; a password iOS generated before the form is sent: not offered.
    cancel(savePasswordRequest.event == .generatedPasswordFilled ? .failed : .userInteractionRequired)
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
    beginList()
    list.busy = true
    whenVisible { [weak self] in self?.startSave(savePasswordRequest) }
  }

  // MARK: Completion

  /// Unlocks off the main thread (Face ID blocks the Keychain read) unless already unlocked,
  /// fills, then locks (the account is released). A password fill of `upgrade` keeps that
  /// login's vault open briefly for a passkey upgrade (`UpgradeSlot`).
  func complete(
    upgrade: Record? = nil, _ fill: @escaping (UnlockedAccount) throws -> Credential
  ) {
    list.busy = true
    whenVisible { [weak self] in self?.unlockAndFill(upgrade, fill) }
  }

  private func unlockAndFill(
    _ upgrade: Record?, _ fill: @escaping (UnlockedAccount) throws -> Credential
  ) {
    let held = unlocked
    let profile = lockedProfile
    guard let request = listRequest, request.isListing else { return }
    work.async {
      guard request.isListing else { return }
      let result = Result { () -> (UnlockedAccount, Credential) in
        let account = try held ?? Account.unlock(active: { request.isListing })
        if let profile, account.personalVaultId() != profile { throw Notice.noVault }
        guard request.isListing else { throw Notice.cancelled }
        return (account, try fill(account))
      }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing else { return }
        if case .success = result {
          guard request.finishSelection() else { return }
          self.endList()
        }
        self.list.busy = false
        self.unlocked = nil
        switch result.map({ $0.1 }) {
        case .success(.password(let credential)):
          if #available(iOS 18.0, *), case .success(let (account, _)) = result {
            UpgradeSlot.shared.passwordFilled(account, upgrade: upgrade)
          }
          self.extensionContext.completeRequest(withSelectedCredential: credential)
        case .success(.passkey(let credential)):
          self.extensionContext.completeAssertionRequest(using: credential)
        case .success(.oneTimeCode(let code)):
          if #available(iOS 18.0, *) {
            self.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
          }
        case .failure(Notice.cancelled) where self.target == nil:
          self.cancel(.userCanceled)  // QuickType pick: nothing else to show
        case .failure(Notice.cancelled):
          break
        case .failure(let error):
          self.list.show(message: Failure.text(error, fallback: .failed))
        }
      }
    }
  }

  // MARK: Choices (save offer, new passkey)

  /// `choices`: (button title, action); Cancel ends the request.
  func ask(_ title: String, _ choices: [(String, () -> Void)]) {
    guard let request = listRequest, request.isListing else { return }
    let alert = UIAlertController(title: title, message: nil, preferredStyle: .alert)
    for (label, action) in choices {
      alert.addAction(UIAlertAction(title: label, style: .default) { [weak self] _ in
        guard self?.listRequest === request, request.isListing else { return }
        action()
      })
    }
    let notNow = String(localized: "Not now")
    alert.addAction(UIAlertAction(title: notNow, style: .cancel) { [weak self] _ in
      guard self?.listRequest === request else { return }
      self?.cancel(.userCanceled)
    })
    (presentedViewController ?? self).present(alert, animated: true)
  }

  static func vaultName(_ v: SaveVault) -> String {
    if !v.name.isEmpty { return v.name }
    return v.personal ? String(localized: "Personal") : String(localized: "shared vault")
  }

  func cancel(_ code: ASExtensionError.Code) {
    guard listRequest?.cancel() == true else { return }
    reportCancellation(code)
  }

  private func reportCancellation(_ code: ASExtensionError.Code) {
    endList()
    extensionContext.cancelRequest(
      withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
  }
}
