import AuthenticationServices
import UIKit

extension CredentialProviderViewController {
  func otherCounterCodes(_ target: Target) {
    guard let request = listRequest, request.isListing, let account = unlocked else { return }
    list.busy = true
    work.async {
      let result = Result { try account.otherCounterCodes(target: target) }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isListing else { return }
        self.list.busy = false
        switch result {
        case .success(let choices):
          self.list.show(choices, empty: String(localized: "No standalone or custom counter codes available here."))
        case .failure(let error):
          self.list.show(message: Failure.text(Failure.noted(.oneTimeCodes, error), fallback: .failed))
        }
      }
    }
  }

  /// HOTP never uses the passive QuickType/TOTP path or a remembered approval.
  func confirmCounterCode(_ suggestion: Suggestion, _ target: Target) {
    guard #available(iOS 18.0, *), let request = listRequest,
      let account = unlocked, let destination = counterCodeDestination(target: target), request.confirm()
    else { return }
    list.busy = true
    let accountName = [suggestion.counterName, suggestion.username, list.context(for: suggestion)]
      .filter { !$0.isEmpty }.joined(separator: " · ")
    let alert = UIAlertController(
      title: String(localized: "Generate and fill next code?"),
      message: String(localized: "Fill \(accountName) in \(destination)?") + "\n\n" + String(
        localized: "The HOTP counter advances even if filling fails. Do not retry automatically. Sync before using another device."),
      preferredStyle: .alert)
    alert.addAction(UIAlertAction(title: String(localized: "Generate and fill"), style: .default) {
      [weak self] _ in
      self?.consumeCounterCode(suggestion, target, account, request)
    })
    alert.addAction(UIAlertAction(title: String(localized: "Not now"), style: .cancel) {
      [weak self] _ in
      guard self?.listRequest === request else { return }
      self?.cancel(.userCanceled)
    })
    (presentedViewController ?? self).present(alert, animated: true)
  }

  private func consumeCounterCode(
    _ suggestion: Suggestion, _ target: Target, _ account: UnlockedAccount,
    _ request: CredentialListRequest
  ) {
    work.async {
      guard request.consume() else { return }
      let result = Result { try Fill.counterCode(account, suggestion, target) }
      DispatchQueue.main.async {
        guard self.listRequest === request, request.isConsuming else { return }
        self.list.busy = false
        switch result {
        case .success(.oneTimeCode(let code)):
          guard request.finish() else { return }
          self.endList()
          if #available(iOS 18.0, *) {
            self.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
          }
        case .success:
          self.cancel(.failed)
        case .failure(let error):
          self.unlocked = nil
          self.list.show(message: Failure.text(error, fallback: .counterCodeFailed))
        }
      }
    }
  }
}

extension Suggestion {
  var counterName: String {
    let label: String
    switch counterField {
    case .customId(_, let name, _): label = name.isEmpty ? String(localized: "Unnamed counter field") : name
    case .customLabel(let name, _): label = name
    default: return title
    }
    return "\(title) · \(label)"
  }
}
