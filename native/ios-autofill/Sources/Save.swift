import AuthenticationServices
import UIKit

/// Save offer of Safari or an app (iOS 26.2): Face ID → `login_check` → save or update, as the
/// desktop bridge (docs/tech/mobile.md § Autofill providers).
@available(iOS 26.2, *)
extension CredentialProviderViewController {
  func startSave(_ request: ASSavePasswordRequest) {
    guard let token = listRequest, token.isListing else { return }
    guard request.event != .generatedPasswordFilled,
      case .web(let url)? = Target.of(request.serviceIdentifier)
    else { return cancel(.failed) }
    let (user, password) = (request.credential.user, request.credential.password)
    list.busy = true
    work.async {
      guard token.isListing else { return }
      let result = Result { () -> (UnlockedAccount, LoginCheck) in
        let prompt = String(localized: "Unlock rs-pass to save the login")
        let account = try Account.unlock(prompt: prompt, active: { token.isListing })
        guard token.isListing else { throw Notice.cancelled }
        do {
          return (account, try account.loginCheck(url: url, username: user, password: password))
        } catch {
          throw Failure.noted(.saveCheck, error, notice: .saveFailed)
        }
      }
      DispatchQueue.main.async {
        guard self.listRequest === token, token.isListing else { return }
        self.list.busy = false
        switch result {
        case .success(let (account, check)):
          self.unlocked = account
          self.decide(check, request, url)
        case .failure(Notice.cancelled): self.cancel(.userCanceled)
        case .failure(let error): self.list.show(message: Failure.text(error, fallback: .failed))
        }
      }
    }
  }

  /// Stored as typed: nothing to do. Update: at once when the user chose to save, asked first
  /// when the form just disappeared. Only a sole Personal destination is implicit.
  private func decide(_ check: LoginCheck, _ request: ASSavePasswordRequest, _ url: String) {
    switch check.action {
    case .none:
      guard listRequest?.finishSelection() == true else { return }
      finishSave()
    case .update:
      guard let vault = check.vaultId, let item = check.itemId,
        let revision = check.revision, !revision.isEmpty else { return cancel(.failed) }
      let update = LoginUpdate(itemId: item, revision: revision)
      let save = { self.save(request, url, vault: vault, update: update) }
      if request.event == .userInitiated {
        save()
      } else {
        ask(
          String(localized: "Update the password of “\(check.title ?? "")” in rs-pass?"),
          [(String(localized: "Update"), save)])
      }
    case .save where check.vaults.isEmpty:
      unlocked = nil
      list.show(message: Notice.noWritableVault.text)
    case .save where check.vaults.count == 1 && check.vaults[0].personal:
      save(request, url, vault: check.vaults[0].vaultId, update: nil)
    case .save:
      ask(
        String(localized: "Save the login in rs-pass?"),
        check.vaults.map { v in
          (String(localized: "Save to \(Self.vaultName(v))"), {
            self.save(request, url, vault: v.vaultId, update: nil)
          })
        })
    }
  }

  private func save(_ request: ASSavePasswordRequest, _ url: String, vault: String, update: LoginUpdate?) {
    guard let token = listRequest, token.isListing, let account = unlocked else { return }
    let (user, password, title) = (request.credential.user, request.credential.password, request.title)
    list.busy = true
    work.async {
      guard token.beginWrite() else { return }
      let result = Result {
        do {
          let saved = try account.loginSave(
            url: url, username: user, password: password, title: title, vaultId: vault, update: update)
          if saved.changed { Account.refreshLockedIndex(account) }
        } catch {
          throw Failure.noted(.saveLogin, error, notice: .saveFailed)
        }
      }
      DispatchQueue.main.async {
        guard self.listRequest === token, token.isConsuming else { return }
        self.list.busy = false
        switch result {
        case .success:
          guard token.finish() else { return }
          self.finishSave()
        case .failure(let error):
          self.unlocked = nil
          self.list.show(message: Failure.text(error, fallback: .saveFailed))
        }
      }
    }
  }

  private func finishSave() {
    endList()
    extensionContext.completeSavePasswordRequest(completionHandler: nil)
  }
}
