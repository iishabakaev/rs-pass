"""Synchronous connect reads over independently owned HTTP connections."""

import builtins
import http.client
import os
import ssl
import threading

from ._errors import (
    ClosedError,
    ConfigurationError,
    Error,
    HTTPError,
    ResponseError,
    ResponseTooLargeError,
    TimeoutError,
    TransportError,
)
from ._protocol import MAX_RESPONSE_BYTES, configuration, decode_response, request_path


class Client:
    """Read connect fields. Instances are reusable and support concurrent reads.

    timeout bounds individual blocking socket operations, not the whole request.
    close rejects new calls; already admitted reads may finish.
    """

    def __init__(
        self,
        endpoint: str,
        token: str,
        *,
        timeout: float = 30,
        allow_http: bool = False,
        ca_file: str | os.PathLike[str] | None = None,
    ) -> None:
        self._scheme, self._host, self._port = configuration(
            endpoint, token, timeout, allow_http
        )
        invalid = False
        try:
            context = ssl.create_default_context(cafile=ca_file)
            if self._scheme == "https":
                context.minimum_version = ssl.TLSVersion.TLSv1_3
                context.set_groups("X25519MLKEM768")
        except (OSError, ValueError, TypeError, AttributeError, NotImplementedError):
            invalid = True
        if invalid:
            raise ConfigurationError()
        self._context = context
        self._timeout = timeout
        self._token: str | None = token
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "<rspass.Client>"

    __str__ = __repr__

    def __enter__(self) -> "Client":
        with self._lock:
            if self._token is None:
                raise ClosedError()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        """Refuse future reads and drop the client's retained token reference."""
        with self._lock:
            self._token = None

    def read(self, vault: str, item: str, field: str) -> str:
        """Return an exact stored field; pass literal, unencoded path segments."""
        return self._get((vault, item, field), "value")

    def fields(self, vault: str, item: str) -> dict[str, str]:
        """Return all stored fields in one item from a single connect response."""
        return self._get((vault, item), "fields")

    def _get(self, segments: tuple[str, ...], property_name: str):
        path = request_path(segments)
        with self._lock:
            if self._token is None:
                raise ClosedError()
            token = self._token
        if self._scheme == "https":
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout, context=self._context
            )
        else:
            connection = http.client.HTTPConnection(
                self._host, self._port, timeout=self._timeout
            )
        error: Error | None = None
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Authorization": "Bearer " + token,
                    "Accept": "application/json",
                },
            )
            with connection.getresponse() as response:
                body = _body(response)
        except Error as failure:
            error = failure
        except builtins.TimeoutError:
            error = TimeoutError()
        except (OSError, http.client.HTTPException, ValueError):
            error = TransportError()
        finally:
            connection.close()
        # Neither a raw transport exception nor its potentially secret text is chained.
        if error is not None:
            raise error
        return decode_response(body, property_name)


def _body(response: http.client.HTTPResponse) -> bytes:
    if response.status != 200:
        raise HTTPError(response.status)
    if response.getheader("Content-Encoding", "identity").lower() != "identity":
        raise ResponseError()
    length = response.getheader("Content-Length")
    if length is not None:
        if not length.isascii() or not length.isdecimal():
            raise ResponseError()
        # Avoid integer conversion of an unbounded header of decimal digits.
        normalized = length.lstrip("0") or "0"
        if len(normalized) > 8 or int(normalized) > MAX_RESPONSE_BYTES:
            raise ResponseTooLargeError()
    body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ResponseTooLargeError()
    if length is not None and not response.chunked and len(body) != int(normalized):
        raise ResponseError()
    return body
