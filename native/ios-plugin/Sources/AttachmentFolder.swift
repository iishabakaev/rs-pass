import Tauri
import UIKit
import UniformTypeIdentifiers

/// The selected folder is accessible only until Rust finishes writing the chosen attachment.
@MainActor
final class AttachmentFolder: NSObject, UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate {
  private var pending: Invoke?
  private var access: (url: URL, token: String)?

  func pick(from presenter: UIViewController?, invoke: Invoke) {
    guard pending == nil, access == nil, let presenter, presenter.viewIfLoaded?.window != nil,
      presenter.presentedViewController == nil else {
      invoke.reject("folder picker unavailable")
      return
    }
    let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder], asCopy: false)
    pending = invoke
    picker.delegate = self
    picker.presentationController?.delegate = self
    presenter.present(picker, animated: true)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    guard let invoke = pending else { return }
    pending = nil
    guard let url = urls.first, url.isFileURL, url.startAccessingSecurityScopedResource() else {
      invoke.reject("folder unavailable")
      return
    }
    let token = UUID().uuidString
    access = (url, token)
    invoke.resolve(["path": url.path, "token": token])
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { cancel() }
  func presentationControllerDidDismiss(_ presentationController: UIPresentationController) { cancel() }
  private func cancel() {
    pending?.resolve([:])
    pending = nil
  }

  func close(token: String) {
    guard let access, access.token == token else { return }
    access.url.stopAccessingSecurityScopedResource()
    self.access = nil
  }
}
