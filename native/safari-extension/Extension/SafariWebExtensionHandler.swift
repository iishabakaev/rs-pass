// Safari's `browser.runtime.sendNativeMessage` arrives here, one request per message, and goes
// to the desktop through the bundled rs-pass-native-host (docs/tech/browser-extension.md
// § Safari). Message contents are never logged.

import Foundation
import SafariServices

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey]
        DispatchQueue.global(qos: .userInitiated).async {
            let reply = NativeHost.call(message)
            let response = NSExtensionItem()
            response.userInfo = [SFExtensionMessageKey: reply as Any]
            context.completeRequest(returningItems: [response], completionHandler: nil)
        }
    }
}
