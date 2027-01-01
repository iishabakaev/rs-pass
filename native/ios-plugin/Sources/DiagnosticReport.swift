import Tauri
import UIKit

struct DiagnosticShareArgs: Decodable {
  let data: String
  let archive: Bool
}

/// Shares only the reviewed report; no log file or application directory is exposed.
final class DiagnosticReport {
  private var sharing = false

  func share(_ args: DiagnosticShareArgs, from presenter: UIViewController?, invoke: Invoke) {
    guard let data = Data(base64Encoded: args.data), !sharing,
      let presenter, presenter.viewIfLoaded?.window != nil,
      presenter.presentedViewController == nil, !presenter.isBeingDismissed
    else {
      invoke.reject("diagnostic share unavailable")
      return
    }

    let files = FileManager.default
    let root = files.temporaryDirectory.appendingPathComponent("rs-pass-diagnostics", isDirectory: true)
    let directory = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
    do {
      // A previous process may have stopped before the share sheet's completion callback.
      if files.fileExists(atPath: root.path) { try files.removeItem(at: root) }
      try files.createDirectory(at: directory, withIntermediateDirectories: true)
      let name = args.archive ? "rs-pass-diagnostics.zip" : "rs-pass-diagnostic-report.txt"
      let file = directory.appendingPathComponent(name)
      try data.write(to: file, options: [.atomic, .completeFileProtection])
      let sheet = UIActivityViewController(activityItems: [file], applicationActivities: nil)
      if let popover = sheet.popoverPresentationController {
        popover.sourceView = presenter.view
        popover.sourceRect = CGRect(
          x: presenter.view.bounds.midX, y: presenter.view.bounds.midY, width: 1, height: 1)
        popover.permittedArrowDirections = []
      }
      sharing = true
      sheet.completionWithItemsHandler = { [weak self] _, _, _, _ in
        try? files.removeItem(at: directory)
        self?.sharing = false
      }
      presenter.present(sheet, animated: true) { invoke.resolve([:]) }
    } catch {
      try? files.removeItem(at: directory)
      invoke.reject("diagnostic share failed")
    }
  }
}
