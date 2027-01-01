import AVFoundation
import Tauri
import UIKit
import VisionKit

struct PairingScanArgs: Decodable {
  let scanId: UInt32
  let title: String
  let cancel: String
}

struct PairingScanId: Decodable {
  let scanId: UInt32
}

@MainActor
final class PairingScanner: NSObject, DataScannerViewControllerDelegate {
  private var request: (id: UInt32, invoke: Invoke)?
  private var cancelledId: UInt32?
  private var scanner: DataScannerViewController?
  private var navigation: UINavigationController?

  override init() {
    super.init()
    NotificationCenter.default.addObserver(
      self, selector: #selector(backgrounded(_:)), name: UIApplication.didEnterBackgroundNotification,
      object: nil)
  }

  func start(_ args: PairingScanArgs, from parent: UIViewController?, invoke: Invoke) {
    if cancelledId == args.scanId {
      cancelledId = nil
      invoke.resolve([:])
      return
    }
    guard request == nil, DataScannerViewController.isSupported, let parent else {
      invoke.reject("pairing camera unavailable")
      return
    }
    request = (args.scanId, invoke)
    Task { [weak self, weak parent] in
      let granted = await AVCaptureDevice.requestAccess(for: .video)
      guard let self, self.request?.id == args.scanId else { return }
      guard granted, DataScannerViewController.isAvailable, let parent,
        parent.viewIfLoaded?.window != nil, parent.presentedViewController == nil,
        UIApplication.shared.applicationState != .background
      else {
        self.finish(unavailable: true)
        return
      }
      self.present(args, from: parent)
    }
    Task { [weak self] in
      try? await Task.sleep(for: .seconds(60))
      if self?.request?.id == args.scanId { self?.finish() }
    }
  }

  func cancel(_ id: UInt32) {
    if request?.id == id {
      finish()
    } else {
      // Closing the form may reach the plugin before its pending scan command.
      cancelledId = id
    }
  }

  @objc private func backgrounded(_ notification: Notification) {
    finish()
  }

  @objc private func cancelCurrent() {
    finish()
  }

  private func present(_ args: PairingScanArgs, from parent: UIViewController) {
    let scanner = DataScannerViewController(
      recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .accurate,
      recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false,
      isPinchToZoomEnabled: true, isGuidanceEnabled: true, isHighlightingEnabled: true)
    scanner.delegate = self
    scanner.navigationItem.title = args.title
    scanner.navigationItem.leftBarButtonItem = UIBarButtonItem(
      title: args.cancel, style: .plain, target: self, action: #selector(cancelCurrent))
    let navigation = UINavigationController(rootViewController: scanner)
    navigation.modalPresentationStyle = .fullScreen
    self.scanner = scanner
    self.navigation = navigation
    parent.present(navigation, animated: true) { [weak self, weak scanner] in
      guard let self, let scanner, self.scanner === scanner else { return }
      do {
        try scanner.startScanning()
      } catch {
        self.finish(unavailable: true)
      }
    }
  }

  func dataScanner(
    _ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
    allItems: [RecognizedItem]
  ) {
    guard scanner === dataScanner, let item = addedItems.first, case .barcode(let barcode) = item,
      let text = barcode.payloadStringValue
    else { return }
    finish(text: text.utf8.count <= 4096 ? text : "")
  }

  func dataScanner(
    _ dataScanner: DataScannerViewController,
    becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable
  ) {
    if scanner === dataScanner { finish(unavailable: true) }
  }

  private func finish(text: String? = nil, unavailable: Bool = false) {
    guard let request else { return }
    self.request = nil
    scanner?.stopScanning()
    scanner = nil
    navigation?.dismiss(animated: true)
    navigation = nil
    if unavailable {
      request.invoke.reject("pairing camera unavailable")
    } else if let text {
      request.invoke.resolve(["text": text])
    } else {
      request.invoke.resolve([:])
    }
  }
}
