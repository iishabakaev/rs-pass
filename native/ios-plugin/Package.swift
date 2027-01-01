// swift-tools-version:5.9
// iOS side of the Tauri plugin `rs-pass` (docs/tech/mobile.md § Tauri plugin `rs-pass`).

import PackageDescription

let package = Package(
  name: "rs-pass-tauri-plugin",
  platforms: [.iOS(.v17)],
  products: [
    .library(name: "rs-pass-tauri-plugin", type: .static, targets: ["rs-pass-tauri-plugin"])
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "rs-pass-tauri-plugin",
      dependencies: [.byName(name: "Tauri")],
      path: "Sources")
  ]
)
