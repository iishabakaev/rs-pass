import AuthenticationServices
import UIKit

/// New passkey from Safari or an app (iOS 17): Face ID → `passkey_place` → login of the site
/// (asked) or a new login → `passkey_create` (docs/tech/mobile.md § Autofill providers).
extension CredentialProviderViewController {
  func startRegistration(_ request: ASCredentialRequest) {
    guard let token = listRequest, token.isListing else { return }
    guard let request = request as? ASPasskeyCredentialRequest,
      let creation = PasskeyCreation(request)
    else { return cancel(.failed) }
    list.busy = true
    work.async {
      guard token.isListing else { return }
      let result = Result { () -> (UnlockedAccount, PasskeyPlace) in
        let prompt = String(localized: "Unlock rs-pass to save the passkey")
        let account = try Account.unlock(prompt: prompt, active: { token.isListing })
        guard token.isListing else { throw Notice.cancelled }
        do {
          return (account, try account.passkeyPlace(creation: creation))
        } catch {
          throw Failure.noted(.passkeyPlace, error, notice: .passkeyFailed)
        }
      }
      DispatchQueue.main.async {
        guard self.listRequest === token, token.isListing else { return }
        self.list.busy = false
        switch result {
        case .success(let (account, place)):
          self.unlocked = account
          self.decide(place, creation, request)
        case .failure(Notice.cancelled): self.cancel(.userCanceled)
        case .failure(let error): self.list.show(message: Failure.text(error, fallback: .failed))
        }
      }
    }
  }

  /// Stored already: the RP's exclude list. A login of the site: asked, or a new login. No
  /// login: choose a destination unless the only choice is Personal.
  private func decide(
    _ place: PasskeyPlace, _ creation: PasskeyCreation, _ request: ASPasskeyCredentialRequest
  ) {
    let create = { (vault: String, item: String?) in
      self.create(creation, request, vault: vault, item: item)
    }
    let vaults = place.vaults
    let newLogin = {
      switch vaults.count {
      case 0:
        self.unlocked = nil
        self.list.show(message: Notice.noWritableVault.text)
      case 1 where vaults[0].personal: create(vaults[0].vaultId, nil)
      default:
        self.ask(
          String(localized: "Save the passkey in rs-pass?"),
          vaults.map { v in
            (String(localized: "Save to \(Self.vaultName(v))"), { create(v.vaultId, nil) })
          })
      }
    }
    if place.exists {
      unlocked = nil
      if #available(iOS 18.0, *) { return cancel(.matchedExcludedCredential) }
      return list.show(message: Notice.passkeyExists.text)
    }
    guard let item = place.itemId else { return newLogin() }
    guard let vault = place.vaultId, let title = place.title,
      let destination = vaults.first(where: { $0.vaultId == vault }) else { return cancel(.failed) }
    let login = "\(title) · \(Self.vaultName(destination))"
    ask(
      String(localized: "Save the passkey for \(creation.rpId) to “\(login)”?"),
      [
        (String(localized: "Save"), { create(vault, item) }),
        (String(localized: "Save as new login"), newLogin),
      ])
  }

  private func create(
    _ creation: PasskeyCreation, _ request: ASPasskeyCredentialRequest, vault: String,
    item: String?
  ) {
    guard let token = listRequest, token.isListing, let account = unlocked else { return }
    list.busy = true
    work.async {
      guard token.beginWrite() else { return }
      let result = Result { () -> Registration in
        do {
          let made = try account.passkeyCreate(creation: creation, vaultId: vault, itemId: item)
          Account.refreshLockedIndex(account)
          return made
        } catch {
          throw Failure.noted(.passkeyCreate, error, notice: .passkeyFailed)
        }
      }
      DispatchQueue.main.async {
        guard self.listRequest === token, token.isConsuming else { return }
        self.list.busy = false
        self.unlocked = nil
        switch result {
        case .success(let made): self.completeRegistration(made, creation, request)
        case .failure(let error): self.list.show(message: Failure.text(error, fallback: .passkeyFailed))
        }
      }
    }
  }

  func completeRegistration(
    _ made: Registration, _ creation: PasskeyCreation, _ request: ASPasskeyCredentialRequest
  ) {
    guard listRequest?.finish() == true else { return }
    endList()
    let credential = ASPasskeyRegistrationCredential(
      relyingParty: creation.rpId, clientDataHash: request.clientDataHash,
      credentialID: made.credentialId, attestationObject: made.attestationObject)
    extensionContext.completeRegistrationRequest(using: credential)
  }

  /// Automatic passkey upgrade (iOS 18, no UI): only into the login filled moments ago.
  @available(iOS 18.0, *)
  func upgrade(_ request: ASPasskeyCredentialRequest) {
    guard let token = listRequest, token.isListing,
      let creation = PasskeyCreation(request), let slot = UpgradeSlot.shared.take()
    else { return cancel(.failed) }
    let (account, record) = slot
    work.async {
      guard token.beginWrite() else { return }
      let made: Registration?
      do {
        made = try account.passkeyUpgrade(
          creation: creation, vaultId: record.vaultId, itemId: record.itemId)
      } catch {
        ProviderDiagnostics.record(.passkeyCreate, error)
        made = nil
      }
      if made != nil { Account.refreshLockedIndex(account) }
      DispatchQueue.main.async {
        guard self.listRequest === token, token.isConsuming else { return }
        guard let made else { return self.cancel(.failed) }
        self.completeRegistration(made, creation, request)
      }
    }
  }
}

extension PasskeyCreation {
  init?(_ request: ASPasskeyCredentialRequest) {
    guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
      return nil
    }
    var excluded: [Data] = []
    if #available(iOS 18.0, *) {
      excluded = request.excludedCredentials?.map(\.credentialID) ?? []
    }
    self.init(
      rpId: identity.relyingPartyIdentifier, userName: identity.userName,
      userHandle: identity.userHandle,
      algorithms: request.supportedAlgorithms.map { Int64($0.rawValue) },
      excludedCredentialIds: excluded,
      userVerificationRequired: request.userVerificationPreference == .required)
  }
}
