package dev.rs_pass.autofill.unlock

import dev.rs_pass.ffi.LoginSave

/** Index refresh is best effort. A failure after commit must never re-enter the write path. */
internal fun commitLogin(
    write: () -> LoginSave,
    refresh: () -> Unit,
    report: (Throwable) -> Unit,
): LoginSave {
    val saved = write()
    if (saved.changed) runCatching(refresh).onFailure(report)
    return saved
}
