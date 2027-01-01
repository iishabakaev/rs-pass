import XCTest

/// rs-pass fills a Safari login from a locked suggestion after Face ID (docs/tech/mobile.md
/// § End-to-end test (iOS)). Expects `mise run e2e:ios`: fresh rs-pass install, reset keychain,
/// Face ID enrolled and matched by the task, login page on http://localhost:$PORT.
final class AutofillTests: XCTestCase {
  private let rsPass = XCUIApplication(bundleIdentifier: "dev.rs-pass.desktop")
  private let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
  private let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")

  private static let password = "correct horse battery staple e2e"
  private static let title = "E2E Web"
  private static let username = "e2e-user"
  private static let itemPassword = "e2e-Secret-42"
  private static let page = "http://localhost:8765/"
  private static let short: TimeInterval = 20
  private static let argon2: TimeInterval = 120
  /// `TEST_RUNNER_RS_PASS_E2E_LANG=ru`: Safari runs with `-AppleLanguages (ru)`, so the AutoFill
  /// extension it hosts is Russian too; the app and Settings stay English.
  private static let russian = ProcessInfo.processInfo.environment["RS_PASS_E2E_LANG"] == "ru"
  /// Extension notice and button (`Localizable.xcstrings`).
  private static let extensionText =
    russian
    ? (
      notice: "Разблокируйте, чтобы увидеть подходящие логины.",
      unlock: "Разблокировать с помощью Face ID"
    )
    : (notice: "Unlock to see the matching logins.", unlock: "Unlock with Face ID")
  /// Safari's address field in that language (the keyboard bar follows the system's).
  private static let address = russian ? "Адрес" : "Address"

  override func setUp() {
    continueAfterFailure = false
    if Self.russian { safari.launchArguments = ["-AppleLanguages", "(ru)"] }
  }

  func testFillsSafariLoginAfterFaceId() {
    enableProvider()
    rsPass.launch()
    openVault()
    addLogin()
    enableBiometricUnlock()
    // Unlock seals the locked index and replaces the QuickType identities.
    tap(control(rsPass, "Lock"))
    _ = rsPass.staticTexts["Unlock vault"].waitForExistence(timeout: Self.short)
    openVault()

    fillInSafari(unlockFirst: false)

    // "Suggest while locked" off: no locked index, the extension unlocks before listing.
    rsPass.activate()
    if rsPass.staticTexts["Unlock vault"].waitForExistence(timeout: 3) { openVault() }  // 30 s auto-lock
    openSettings("Autofill")
    let suggest = rsPass.switches["Suggest while locked"]
    scrollTo(suggest, in: rsPass)
    tap(suggest)
    XCTAssertTrue(
      wait(rsPass, until: { (suggest.value as? String) == "0" }, Self.short),
      "Suggest while locked stayed on\n\(rsPass.debugDescription)")
    fillInSafari(unlockFirst: true)
  }

  func testSafariWebExtensionFillsAfterFaceId() throws {
    guard ProcessInfo.processInfo.environment["RS_PASS_E2E_SAFARI"] == "1" else {
      throw XCTSkip("Run on a dedicated Safari Web Extension simulator")
    }
    let secretKey = try XCTUnwrap(ProcessInfo.processInfo.environment["RS_PASS_E2E_SECRET_KEY"])
    rsPass.launch()
    openVault(secretKey: secretKey)
    enableBiometricUnlock()
    tap(control(rsPass, "Lock"))
    _ = rsPass.staticTexts["Unlock vault"].waitForExistence(timeout: Self.short)
    openVault()

    safari.launch()
    open(Self.page)
    let item = safari.descendants(matching: .any).matching(
      NSPredicate(format: "label == %@", "rs-pass")).firstMatch
    let manage = safari.cells["ManageExtensions"].firstMatch
    openSafariExtensions(item, manage)
    if !item.exists {
      tap(manage)
      let safariToggle = safari.switches.firstMatch
      if (safariToggle.value as? String) != "1" { tap(safariToggle) }
      tap(safari.buttons["Done"].firstMatch)
      if !item.exists { openSafariExtensions(item, manage) }
    }
    tap(item)
    let permission = safari.buttons.matching(
      NSPredicate(format: "label BEGINSWITH %@", "Allow")).firstMatch
    if permission.waitForExistence(timeout: 3) { tap(permission) }
    if safari.buttons["Done"].exists { tap(safari.buttons["Done"]) }
    let reload = safari.buttons["ReloadButton"].firstMatch
    if reload.isHittable { tap(reload) } else { open(Self.page) }
    let user = safari.webViews.textFields["Username"]
    tap(user)
    let menu = safari.webViews.otherElements["rs-pass suggestions"].firstMatch
    if menu.waitForExistence(timeout: 6) {
      print("Selecting the inline Safari Web Extension login")
      menu.coordinate(withNormalizedOffset: CGVector(dx: 0.2, dy: 0.25)).tap()
    } else {
      openSafariExtensions(item, manage)
      tap(item)
      let row = safari.buttons.matching(NSPredicate(format: "label CONTAINS %@", Self.title)).firstMatch
      let unlock = safari.buttons["Unlock to see matching logins"].firstMatch
      if !row.waitForExistence(timeout: 3), unlock.exists { tap(unlock) }
      print("Selecting the Safari Web Extension popup login")
      tap(row)
    }
    XCTAssertTrue(wait(safari, until: { (user.value as? String) == Self.username }, Self.short))
    XCTAssertEqual((safari.webViews.secureTextFields["Password"].value as? String)?.count,
      Self.itemPassword.count)
  }

  private func openSafariExtensions(_ item: XCUIElement, _ manage: XCUIElement) {
    let opened = { item.isHittable || manage.isHittable }
    if opened() { return }
    let button = safari.buttons["PageFormatMenuButton"].firstMatch
    find(button)
    if button.isHittable {
      button.tap()
      if wait(safari, until: opened, 3) { return }
    }
    // Safari can report an invalid hit point as the compact toolbar settles after navigation.
    let frame = button.frame
    XCTAssertTrue(!frame.isEmpty && safari.frame.contains(frame))
    safari.coordinate(withNormalizedOffset: .zero).withOffset(
      CGVector(dx: frame.midX - safari.frame.minX, dy: frame.midY - safari.frame.minY)).tap()
    XCTAssertTrue(wait(safari, until: opened, Self.short), safari.debugDescription)
  }

  private func fillInSafari(unlockFirst: Bool) {
    safari.launch()
    open(Self.page)
    let user = safari.webViews.textFields["Username"]
    tap(user)
    pickSuggestion(unlockFirst: unlockFirst)
    XCTAssertTrue(
      wait(safari, until: { (user.value as? String) == Self.username }, Self.short),
      "username not filled\n\(safari.debugDescription)")
    let pass = safari.webViews.secureTextFields["Password"]
    XCTAssertEqual((pass.value as? String)?.count, Self.itemPassword.count)
  }

  // MARK: rs-pass app (WebView, accessible names from ui/)

  /// Creates the vault on a fresh install; unlocks an existing one (reruns while debugging).
  private func openVault(secretKey: String? = nil) {
    let create = rsPass.staticTexts["Create your vault"]
    let unlock = rsPass.staticTexts["Unlock vault"]
    let lock = rsPass.buttons["Lock"]
    XCTAssertTrue(
      wait(rsPass, until: { create.exists || unlock.exists || lock.exists }, Self.argon2),
      "no first run or unlock screen\n\(rsPass.debugDescription)")
    // Biometric unlock on: the lock screen's own Face ID prompt (matched by the task) may have
    // opened the vault already.
    if lock.exists && !create.exists && !unlock.exists { return }
    let faceId = rsPass.buttons["Unlock with Face ID"]
    if unlock.exists && faceId.waitForExistence(timeout: 3) {
      // Biometric unlock on: Face ID first (matched by the task); its prompt may already run.
      if faceId.isEnabled && faceId.isHittable { faceId.tap() }
    } else if unlock.exists {
      if let secretKey {
        tap(control(rsPass, "New device? Enter Secret Key"))
        type(rsPass.textFields["Secret Key"], secretKey)
      }
      type(rsPass.secureTextFields["Master password"], Self.password)
      tap(control(rsPass, "Unlock"))
    } else {
      type(rsPass.secureTextFields["Master password"], Self.password)
      type(rsPass.secureTextFields["Confirm password"], Self.password)
      tap(control(rsPass, "Create vault"))
      find(rsPass.staticTexts["Emergency Kit"], Self.argon2)
      tap(control(rsPass, "I saved my Secret Key"))
      tap(control(rsPass, "Continue"))
      // The first-run offer turns biometric unlock on without the password again.
      tap(control(rsPass, "Turn on Face ID"))
    }
    find(rsPass.buttons["Lock"], Self.argon2)
  }

  private func addLogin() {
    if rsPass.staticTexts[Self.title].exists { return }
    tap(control(rsPass, "New item"))
    tap(control(rsPass, "Login"))
    type(rsPass.textFields["Title"], Self.title)
    type(rsPass.textFields["Username"], Self.username)
    type(field(rsPass, "Password"), Self.itemPassword)
    type(rsPass.textFields["Website 1 (primary)"], Self.page)
    tap(control(rsPass, "Save"))
    find(rsPass.staticTexts[Self.username])
  }

  /// Settings → "Unlock with Face ID" (already on from the first-run offer on a fresh install);
  /// also seals the locked index.
  private func enableBiometricUnlock() {
    openSettings("Security")
    let toggle = rsPass.switches["Unlock with Face ID"]
    scrollTo(toggle, in: rsPass)
    if (toggle.value as? String) == "1" { return }
    tap(toggle)
    // Return submits: the keyboard toolbar covers the dialog's button.
    type(rsPass.secureTextFields["Master password"], Self.password + "\n")
    let dialog = rsPass.staticTexts["Turn on Face ID"]
    XCTAssertTrue(
      wait(rsPass, until: { !dialog.exists && (toggle.value as? String) == "1" }, Self.argon2),
      "biometric unlock stayed off\n\(rsPass.debugDescription)")
  }

  /// Phones list the Settings sections on their own screen; each opens as a sub-screen.
  private func openSettings(_ section: String) {
    tap(control(rsPass, "Settings"))
    tap(control(rsPass, section))
  }

  // MARK: iOS Settings, Safari

  private func enableProvider() {
    settings.launch()
    tap(settings.cells["General"].exists ? settings.cells["General"] : settings.staticTexts["General"])
    let autofill = settings.staticTexts["AutoFill & Passwords"]
    scrollTo(autofill, in: settings)
    tap(autofill)
    let provider = settings.switches["AutoFillFromrs-passToggle"]
    scrollTo(provider, in: settings)
    if (provider.value as? String) != "1" { tap(provider.switches.firstMatch) }
    XCTAssertTrue(
      wait(settings, until: { (provider.value as? String) == "1" }, Self.short),
      "provider not enabled\n\(settings.debugDescription)")
  }

  private func open(_ url: String) {
    let label = Self.address
    let address = safari.textFields[label].exists ? safari.textFields[label] : safari.buttons[label]
    tap(address)
    let field = safari.textFields[label]
    find(field)
    field.typeText(url + "\n")
    find(safari.webViews.textFields["Username"])
  }

  /// rs-pass QuickType suggestion (identity store), else Passwords key → rs-pass → list.
  /// Face ID is matched by the task.
  private func pickSuggestion(unlockFirst: Bool) {
    let byName = NSPredicate(format: "label CONTAINS %@", Self.username)
    let suggestion = safari.buttons.matching(byName).firstMatch
    if !unlockFirst && suggestion.waitForExistence(timeout: 5) { return suggestion.tap() }
    tap(safari.buttons["Passwords"])
    tap(safari.buttons["rs-pass"])
    // Extension UI, hosted in Safari; without a locked index it unlocks first.
    if unlockFirst {
      find(safari.staticTexts[Self.extensionText.notice])
      tap(safari.buttons[Self.extensionText.unlock])
      type(safari.searchFields["rs-pass-login-search"], Self.username)
    }
    tap(safari.staticTexts[Self.title])
  }

  // MARK: helpers

  /// Button, link or plain element by accessible name (WebView roles vary).
  private func control(_ app: XCUIApplication, _ name: String) -> XCUIElement {
    app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", name)).firstMatch
  }

  private func field(_ app: XCUIApplication, _ name: String) -> XCUIElement {
    let secure = app.secureTextFields[name]
    return secure.exists ? secure : app.textFields[name]
  }

  @discardableResult
  private func find(_ element: XCUIElement, _ timeout: TimeInterval = short) -> XCUIElement {
    if !element.waitForExistence(timeout: timeout) {
      XCTFail("not found: \(element)\n\(XCUIApplication(bundleIdentifier: frontmost()).debugDescription)")
    }
    return element
  }

  private func tap(_ element: XCUIElement) {
    find(element).tap()
  }

  private func type(_ element: XCUIElement, _ text: String) {
    tap(element)
    element.typeText(text)
  }

  /// Scrolls until `element` is in the upper 70 % of the window (clear of tab bars).
  private func scrollTo(_ element: XCUIElement, in app: XCUIApplication) {
    let visible = { element.exists && element.isHittable && element.frame.maxY < app.frame.height * 0.7 }
    for _ in 0..<8 where !visible() {
      app.swipeUp()
    }
    find(element)
  }

  private func wait(_ app: XCUIApplication, until done: () -> Bool, _ timeout: TimeInterval) -> Bool {
    let end = Date().addingTimeInterval(timeout)
    while Date() < end {
      if done() { return true }
      RunLoop.current.run(until: Date().addingTimeInterval(0.5))
    }
    return done()
  }

  private func frontmost() -> String {
    for app in [safari, settings] where app.state == .runningForeground {
      return app == safari ? "com.apple.mobilesafari" : "com.apple.Preferences"
    }
    return "dev.rs-pass.desktop"
  }
}
