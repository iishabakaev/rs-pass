import XCTest

final class WidgetShortcutTests: XCTestCase {
  @MainActor
  func testGeneratorShortcutAcrossLaunchAndLock() throws {
    guard ProcessInfo.processInfo.environment["RS_PASS_E2E_WIDGET"] == "1" else {
      throw XCTSkip("Run on a fresh, dedicated widget test simulator")
    }
    continueAfterFailure = false

    let app = XCUIApplication(bundleIdentifier: "dev.rs-pass.desktop")
    let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    // Tauri mirrors stderr into OSLog, which XCTest can mirror back into stderr.
    app.launchEnvironment["OS_ACTIVITY_MODE"] = "disable"
    let password = "correct horse battery widget test"
    let secretKey = try XCTUnwrap(ProcessInfo.processInfo.environment["RS_PASS_E2E_WIDGET_SECRET_KEY"])
    let unlock = app.staticTexts["Unlock vault"]
    let generator = control("Regenerate", in: app)
    let items = control("Items", in: app)

    try requestWidgetURL("cold", from: springboard)
    XCTAssertTrue(unlock.waitForExistence(timeout: 30))
    XCTAssertFalse(generator.exists)
    unlockWithPassword(password, secretKey: secretKey, in: app)
    XCTAssertTrue(generator.waitForExistence(timeout: 25), "Cold shortcut was lost during unlock")

    XCTAssertTrue(items.waitForExistence(timeout: 15))
    items.tap()
    XCTAssertTrue(generator.waitForNonExistence(timeout: 15))
    XCUIDevice.shared.press(.home)
    try requestWidgetURL("warm", from: springboard)
    XCTAssertTrue(generator.waitForExistence(timeout: 25), "Warm shortcut did not open Generator")

    items.tap()
    tap("Lock", in: app)
    XCTAssertTrue(unlock.waitForExistence(timeout: 15))
    XCUIDevice.shared.press(.home)
    try requestWidgetURL("locked", from: springboard)
    XCTAssertTrue(unlock.waitForExistence(timeout: 15))
    XCTAssertFalse(generator.exists)
    unlockWithPassword(password, secretKey: secretKey, in: app)
    XCTAssertTrue(generator.waitForExistence(timeout: 25), "Locked shortcut was lost during unlock")
  }

  @MainActor
  private func requestWidgetURL(_ phase: String, from springboard: XCUIApplication) throws {
    let marker = FileManager.default.temporaryDirectory.appendingPathComponent("widget-open-\(phase)")
    try Data().write(to: marker, options: .atomic)
    let open = springboard.alerts.buttons["Open"]
    if open.waitForExistence(timeout: 8) {
      open.tap()
    }
  }

  @MainActor
  private func unlockWithPassword(_ password: String, secretKey: String, in app: XCUIApplication) {
    let showKey = control("New device? Enter Secret Key", in: app)
    if showKey.exists {
      showKey.tap()
      type(secretKey, into: app.textFields["Secret Key"])
    }
    type(password + "\n", into: app.secureTextFields["Master password"])
    let submit = app.buttons["Unlock"]
    if submit.exists && submit.isEnabled {
      submit.tap()
    }
  }

  @MainActor
  private func control(_ name: String, in app: XCUIApplication) -> XCUIElement {
    app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", name)).firstMatch
  }

  @MainActor
  private func tap(_ name: String, in app: XCUIApplication) {
    let control = control(name, in: app)
    XCTAssertTrue(control.waitForExistence(timeout: 20))
    control.tap()
  }

  @MainActor
  private func type(_ text: String, into field: XCUIElement) {
    XCTAssertTrue(field.waitForExistence(timeout: 30))
    field.tap()
    field.typeText(text)
  }
}
