// Containing app of the Safari extension: says how to turn it on and opens Safari's settings.

import SafariServices
import SwiftUI

private let extensionID = "dev.rs-pass.safari.extension"

@main
struct RsPassSafariApp: App {
    var body: some Scene {
        WindowGroup {
            StatusView()
        }
        .windowResizability(.contentSize)
    }
}

struct StatusView: View {
    @State private var enabled: Bool?

    var body: some View {
        VStack(spacing: 12) {
            Text("rs-pass for Safari").font(.title2)
            Text(status).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            Text("needs_desktop").font(.footnote).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("open_settings") {
                SFSafariApplication.showPreferencesForExtension(withIdentifier: extensionID)
            }
        }
        .padding(24)
        .frame(width: 400)
        .task { refresh() }
    }

    private var status: LocalizedStringKey {
        switch enabled {
        case .some(true): "enabled"
        case .some(false): "disabled"
        case .none: "unknown"
        }
    }

    private func refresh() {
        SFSafariExtensionManager.getStateOfSafariExtension(withIdentifier: extensionID) { state, _ in
            DispatchQueue.main.async { enabled = state?.isEnabled }
        }
    }
}
