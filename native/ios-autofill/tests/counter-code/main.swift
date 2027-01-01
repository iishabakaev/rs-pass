import Foundation

func check(_ condition: @autoclosure () -> Bool, _ message: String) {
  precondition(condition(), message)
}

// The queued worker must not consume after cancellation, even with a captured account.
let cancelled = CredentialListRequest()
check(cancelled.confirm(), "first selection confirms")
let ready = DispatchSemaphore(value: 0)
let resume = DispatchSemaphore(value: 0)
let ended = DispatchSemaphore(value: 0)
DispatchQueue.global().async {
  ready.signal()
  resume.wait()
  check(!cancelled.consume(), "cancelled queued worker cannot consume")
  ended.signal()
}
ready.wait()
cancelled.cancel()
resume.signal()
ended.wait()
check(!cancelled.isListing, "cancelled unlock cannot restore the account")
check(!cancelled.finish(), "cancelled request cannot deliver")

// Cancellation after the worker's claim can skip a counter; the result is discarded.
let started = CredentialListRequest()
check(started.confirm(), "selection confirms")
check(!started.confirm(), "duplicate selection refused")
check(started.consume(), "explicit approval claims consumption")
check(!started.consume(), "duplicate approval cannot consume twice")
started.cancel()
check(!started.finish(), "late result cannot reach the OS")

// Replacing a list leaves only its new token live, including pending unlock callbacks.
let old = CredentialListRequest()
old.cancel()
let fresh = CredentialListRequest()
check(!old.isListing, "old unlock callback stays cancelled")
check(fresh.isListing, "new list can unlock")
check(!fresh.consume(), "listing never consumes")
check(fresh.confirm(), "new selection confirms")
check(fresh.consume(), "new approval consumes once")
check(fresh.finish(), "live result delivered once")
check(!fresh.cancel(), "cancellation cannot withdraw an already claimed OS submission")
check(!fresh.finish(), "duplicate result refused")

// Device lock invalidates a password selection even if the worker has already read it.
let pending = CredentialListRequest()
pending.cancel()
check(!pending.finishSelection(), "cancelled fill cannot deliver")
let password = CredentialListRequest()
check(password.finishSelection(), "live password fill can deliver")
check(!password.finishSelection(), "cannot deliver a second password")
// The same barrier precedes loginSave, passkeyCreate and a conditional upgrade.
let save = CredentialListRequest()
let queued = DispatchSemaphore(value: 0)
let release = DispatchSemaphore(value: 0)
let drained = DispatchSemaphore(value: 0)
DispatchQueue.global().async {
  queued.signal()
  release.wait()
  check(!save.beginWrite(), "a stale decision cannot start a write")
  check(!save.finishSelection(), "a stale QuickType pick cannot authorize an upgrade")
  drained.signal()
}
queued.wait()
save.cancel()
let next = CredentialListRequest()
release.signal()
drained.wait()
check(next.beginWrite(), "replacement request may commit")
check(!next.beginWrite(), "duplicate confirmation cannot write")
check(next.finish(), "deliver the commit once")
check(!next.cancel(), "late cancel cannot answer twice")

let committed = CredentialListRequest()
check(committed.beginWrite(), "write claimed before cancellation")
check(committed.cancel(), "discard pending reply")
check(!committed.finish() && !committed.beginWrite(), "no reply or retry after cancellation")
let assertion = CredentialListRequest()
check(assertion.finishSelection() && !assertion.cancel(), "assertion and TOTP delivery are terminal")
print("Credential request lifecycle passed")
