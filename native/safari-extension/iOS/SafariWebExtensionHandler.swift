import Foundation
import SafariServices

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
  func beginRequest(with context: NSExtensionContext) {
    let item = context.inputItems.first as? NSExtensionItem
    let message = item?.userInfo?[SFExtensionMessageKey]
    DispatchQueue.global(qos: .userInitiated).async {
      let response = NSExtensionItem()
      response.userInfo = [SFExtensionMessageKey: SafariVault.reply(to: message)]
      context.completeRequest(returningItems: [response])
    }
  }
}
