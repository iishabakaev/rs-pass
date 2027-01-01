import Foundation

let queue = PendingActions()
let first = URL(string: "otpauth://totp/first")!
let second = URL(string: "otpauth://totp/second")!
let start: Int64 = 1_715_000_123_456
let minute: Int64 = 60_000
queue.accept(first, at: start)
queue.accept(first, at: start + 1)
let link = queue.takeLink(at: start + 9 * minute)!
precondition(link.receivedMs == start && link.url == first)
precondition(queue.takeLink(at: start + 9 * minute) == nil)
for age in [10 * minute, 11 * minute, -1] {
  queue.accept(first, at: start)
  precondition(queue.takeLink(at: start + age) == nil)
}

let oldProfile = queue.currentProfile
let oldToken = UUID()
let oldRequest = queue.accept(oldToken)
queue.accept(first, at: start)
precondition(queue.reset() == oldProfile)
precondition(!queue.hasToken && !queue.isCurrent(oldRequest))
precondition(queue.takeLink(at: start) == nil && queue.takeToken() == nil)
precondition(queue.currentProfile != oldProfile)

queue.accept(second, at: start + minute)
queue.expire(link.id)
let next = queue.takeLink(at: start + 2 * minute)!
precondition(next.id != link.id && next.url == second && next.receivedMs == start + minute)

let claimed = queue.accept(oldToken)
precondition(queue.takeToken()?.1 == claimed)
_ = queue.reset()
let currentToken = UUID()
let current = queue.accept(currentToken)
precondition(!queue.isCurrent(claimed) && queue.isCurrent(current))
precondition(queue.takeToken()?.0 == currentToken)
precondition(!queue.hasToken && queue.takeToken() == nil)
print("Passed setup receipt, expiry, replacement, reset and transfer ownership")
