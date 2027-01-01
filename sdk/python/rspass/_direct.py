"""Optional native SDK. The connect client has no dependency on this library."""

from ._errors import ClosedError, Error, ReferenceError


class DirectError(Error):
    """Local storage, relay authentication, sync or verification failed."""

    message = "direct relay read failed"


class _Closed(ClosedError):
    message = "direct reader is closed"


class _Reference(ReferenceError):
    message = "invalid or unavailable field reference"


class DirectClient:
    """Decrypt authorized fields locally using an rsst1 service account token.

    Reads are serialized and contact the relay each time. close waits for a read in
    progress, then drops the keys and deletes the client's temporary encrypted cache.
    """

    def __init__(self, token: str) -> None:
        native = None
        try:
            from ._native import rs_pass_service_ffi as native
        except (ImportError, OSError):
            pass
        if native is None:
            raise RuntimeError("build the native SDK with mise run sdk:python:direct:build")
        self._native = native
        if not isinstance(token, str) or not token.isascii() or len(token) > 1024 * 1024:
            raise DirectError()
        try:
            self._reader = native.DirectReader(token)
            return
        except native.DirectError:
            pass
        raise DirectError()

    def __repr__(self) -> str:
        return "<rspass.DirectClient>"

    __str__ = __repr__

    def __enter__(self) -> "DirectClient":
        if self._reader is None:
            raise _Closed()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        reader = self._reader
        if reader is not None:
            reader.close()
            self._reader = None

    def vaults(self) -> tuple[str, ...]:
        """Return the vault UUIDs listed in the token without contacting the relay."""
        reader = self._reader
        if reader is None:
            raise _Closed()
        try:
            return tuple(reader.vaults())
        except self._native.DirectError.Closed:
            failure = _Closed()
        except self._native.DirectError:
            failure = DirectError()
        raise failure

    def read(self, vault: str, item: str, field: str) -> str:
        """Resolve literal strings. Use a full vault UUID and an item UUID or unique title."""
        reader = self._reader
        if reader is None:
            raise _Closed()
        if not all(isinstance(s, str) and s and len(s) <= 4096 for s in (vault, item, field)):
            raise _Reference()
        try:
            return reader.read(vault, item, field)
        except self._native.DirectError.Reference:
            failure = _Reference()
        except self._native.DirectError.Closed:
            failure = _Closed()
        except self._native.DirectError:
            failure = DirectError()
        except UnicodeError:
            failure = _Reference()
        raise failure
