import UIKit

/// Wraps tao's app and scene callbacks for launch data it does not forward to Rust. Warm `otpauth://`
/// links still come through `RunEvent::Opened`.
enum LaunchUrl {
  private static var installed = false

  private typealias DidFinishLaunching =
    @convention(c) (AnyObject, Selector, UIApplication, NSDictionary?) -> Bool
  private typealias WillConnect =
    @convention(c) (AnyObject, Selector, UIScene, UISceneSession, UIScene.ConnectionOptions) -> Void
  private typealias ContinueActivity =
    @convention(c) (AnyObject, Selector, UIScene, NSUserActivity) -> Void

  /// tao registers its delegates when the event loop is created.
  static func install() {
    guard !installed else { return }
    installed = true
    if let delegate = NSClassFromString("AppDelegate") {
      installAppLaunch(delegate)
    }
    if let delegate = NSClassFromString("TaoSceneDelegate") {
      installConnect(delegate)
      installContinuation(delegate)
    }
  }

  private static func installAppLaunch(_ delegate: AnyClass) {
    let selector = #selector(UIApplicationDelegate.application(_:didFinishLaunchingWithOptions:))
    guard let method = class_getInstanceMethod(delegate, selector) else { return }
    let original = unsafeBitCast(method_getImplementation(method), to: DidFinishLaunching.self)
    let wrapped: @convention(block) (AnyObject, UIApplication, NSDictionary?) -> Bool = {
      this, app, options in
      if let link = options?[UIApplication.LaunchOptionsKey.url.rawValue] as? URL {
        PendingActions.shared.accept(link)
        WidgetShortcut.acceptLaunchURL(link)
      }
      return original(this, selector, app, options)
    }
    method_setImplementation(method, imp_implementationWithBlock(wrapped))
  }

  private static func installConnect(_ delegate: AnyClass) {
    let selector = #selector(UISceneDelegate.scene(_:willConnectTo:options:))
    guard let method = class_getInstanceMethod(delegate, selector) else { return }
    let original = unsafeBitCast(method_getImplementation(method), to: WillConnect.self)
    let wrapped:
      @convention(block) (AnyObject, UIScene, UISceneSession, UIScene.ConnectionOptions) -> Void = {
        this, scene, session, options in
        if let link = options.urlContexts.map(\.url).last(where: { $0.scheme == "otpauth" }) {
          PendingActions.shared.accept(link)
        }
        for context in options.urlContexts { WidgetShortcut.acceptLaunchURL(context.url) }
        original(this, selector, scene, session, options)
        if #available(iOS 26.0, *) {
          for activity in options.userActivities { CredentialExchange.accept(activity) }
        }
      }
    method_setImplementation(method, imp_implementationWithBlock(wrapped))
  }

  private static func installContinuation(_ delegate: AnyClass) {
    let selector = #selector(UISceneDelegate.scene(_:continue:))
    guard let method = class_getInstanceMethod(delegate, selector) else { return }
    let original = unsafeBitCast(method_getImplementation(method), to: ContinueActivity.self)
    let wrapped: @convention(block) (AnyObject, UIScene, NSUserActivity) -> Void = {
      this, scene, activity in
      if #available(iOS 26.0, *), CredentialExchange.handles(activity) {
        CredentialExchange.accept(activity)
      } else {
        original(this, selector, scene, activity)
      }
    }
    method_setImplementation(method, imp_implementationWithBlock(wrapped))
  }
}
