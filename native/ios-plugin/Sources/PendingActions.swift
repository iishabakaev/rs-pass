import Foundation

/// Launch callbacks can precede the plugin, and arrive off the executor that redeems a transfer.
final class PendingActions {
  struct Link {
    let url: URL
    let receivedMs: Int64
    let id = UUID()
  }

  static let shared = PendingActions()
  private static let lifetimeMs: Int64 = 10 * 60 * 1000
  private let lock = NSLock()
  private var link: Link?
  private var token: UUID?
  private var revision = UUID()
  private var profile = UUID()

  static func nowMs() -> Int64 {
    Int64(Date().timeIntervalSince1970 * 1000)
  }

  func accept(_ url: URL, at receivedMs: Int64 = nowMs()) {
    guard url.scheme == "otpauth" else { return }
    let next = Link(url: url, receivedMs: receivedMs)
    // Both app and scene launch options can carry the same URL.
    let queued = lock.withLock {
      guard link?.url != url else { return false }
      link = next
      return true
    }
    guard queued else { return }
    // Capture only the ID. The timer must neither keep the seed nor drop a later URL.
    let id = next.id
    DispatchQueue.global().asyncAfter(wallDeadline: .now() + .milliseconds(Int(Self.lifetimeMs))) {
      self.expire(id)
    }
  }

  func expire(_ id: UUID) {
    lock.withLock {
      if link?.id == id { link = nil }
    }
  }

  func takeLink(at now: Int64 = nowMs()) -> Link? {
    lock.withLock {
      defer { link = nil }
      guard let link, now >= link.receivedMs, now - link.receivedMs < Self.lifetimeMs else {
        return nil
      }
      return link
    }
  }

  var currentProfile: UUID { lock.withLock { profile } }
  var hasToken: Bool { lock.withLock { token != nil } }

  func accept(_ token: UUID) -> UUID {
    lock.withLock {
      revision = UUID()
      self.token = token
      return revision
    }
  }

  func takeToken() -> (UUID, UUID)? {
    lock.withLock {
      defer { token = nil }
      return token.map { ($0, revision) }
    }
  }

  func isCurrent(_ id: UUID) -> Bool { lock.withLock { revision == id } }

  /// Invalidate both queued and already claimed requests as one profile change.
  func reset() -> UUID {
    lock.withLock {
      let previous = profile
      profile = UUID()
      revision = UUID()
      link = nil
      token = nil
      return previous
    }
  }
}
