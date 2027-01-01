import Foundation
import Tauri

@MainActor
enum WidgetShortcut {
  private static var pending = false
  private static var listener: Channel?

  nonisolated static func acceptLaunchURL(_ url: URL) {
    guard url.absoluteString == "rs-pass://generator" || url.absoluteString == "rs-pass://generator/" else {
      return
    }
    Task { @MainActor in coldLaunch() }
  }

  private static func coldLaunch() {
    if let listener {
      listener.send([:])
    } else {
      pending = true
    }
  }

  static func listen(_ channel: Channel) {
    listener = channel
    if pending {
      pending = false
      channel.send([:])
    }
  }
}

private struct WidgetShortcutListener: Decodable {
  let channel: Channel
}

extension RsPassPlugin {
  @objc public func widgetShortcutListen(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(WidgetShortcutListener.self)
    Task { @MainActor in
      WidgetShortcut.listen(args.channel)
      invoke.resolve([:])
    }
  }
}
