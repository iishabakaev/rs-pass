import Foundation

/// One provider request. Cancellation races with the worker's single write or consumption claim;
/// once claimed, the counter may advance. Finish claims delivery; later cancellation cannot
/// withdraw that OS submission. A cancellation that wins first discards the result.
final class CredentialListRequest {
  private enum Phase { case listing, confirming, consuming, finished, cancelled }
  private let lock = NSLock()
  private var phase = Phase.listing

  var isListing: Bool {
    lock.lock()
    defer { lock.unlock() }
    return phase == .listing
  }

  var isConsuming: Bool {
    lock.lock()
    defer { lock.unlock() }
    return phase == .consuming
  }

  func finishSelection() -> Bool { transition(from: .listing, to: .finished) }

  func beginWrite() -> Bool { transition(from: .listing, to: .consuming) }
  func confirm() -> Bool { transition(from: .listing, to: .confirming) }
  func consume() -> Bool { transition(from: .confirming, to: .consuming) }
  func finish() -> Bool { transition(from: .consuming, to: .finished) }

  @discardableResult
  func cancel() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard phase != .finished, phase != .cancelled else { return false }
    phase = .cancelled
    return true
  }

  private func transition(from: Phase, to: Phase) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard phase == from else { return false }
    phase = to
    return true
  }
}
