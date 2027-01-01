import UIKit

extension CredentialProviderViewController {
  func searchPasswords(_ query: String, matches: [Suggestion]) {
    guard let request = listRequest, let account = unlocked else { return }
    work.async { [self] in
      guard request.isListing else { return }
      let result = Result { try account.passwordPicker(query: query) }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing, self.unlocked === account else { return }
        self.list.busy = false
        switch result {
        case .success(let picker):
          self.list.showPasswords(matches: matches, picker: picker, query: query) { [weak self] text in
            guard self?.listRequest === request, request.isListing else { return }
            self?.searchPasswords(text, matches: matches)
          }
        case .failure(let error):
          self.unlocked = nil
          self.list.show(message: Failure.text(Failure.noted(.suggestions, error), fallback: .failed))
        }
      }
    }
  }

  func pickPassword(_ selection: CredentialSelection, _ target: Target, _ account: UnlockedAccount) {
    guard let request = listRequest, request.isListing else { return }
    list.busy = true
    work.async {
      let result = Result {
        try account.passwordDestination(selection: selection, target: target)
      }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing, self.unlocked === account else { return }
        switch result {
        case .success(nil):
          let record = Record(vaultId: selection.vaultId, itemId: selection.itemId)
          self.complete(upgrade: record) { try Fill.password($0, selection, target) }
        case .success(let origin?):
          self.confirmPassword(selection, target, origin, request)
        case .failure(let error):
          self.list.busy = false
          let alert = UIAlertController(
            title: Failure.text(Failure.noted(.fill, error, notice: .noMatch), fallback: .failed),
            message: nil, preferredStyle: .alert)
          alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
          self.present(alert, animated: true)
        }
      }
    }
  }

  private func confirmPassword(
    _ selection: CredentialSelection, _ target: Target, _ origin: String, _ request: CredentialListRequest
  ) {
    let alert = UIAlertController(
      title: String(localized: "Fill password anyway?"),
      message: String(localized: "This login does not match \(origin). Only fill if you trust this site."),
      preferredStyle: .alert)
    alert.addAction(UIAlertAction(title: String(localized: "Fill once"), style: .destructive) {
      [weak self] _ in
      guard let self, self.listRequest === request, request.isListing, self.unlocked != nil else { return }
      self.complete { try Fill.confirmedPassword($0, selection, target, origin) }
    })
    alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel) {
      [weak self] _ in
      guard let self, self.listRequest === request else { return }
      self.list.busy = false
    })
    present(alert, animated: true)
  }
}
