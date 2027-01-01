"""Fixed-message failures; never include server bodies or transport details."""


class Error(Exception):
    """Base class for connect SDK failures."""

    message = "connect request failed"

    def __init__(self) -> None:
        super().__init__(self.message)


class ConfigurationError(Error):
    message = "invalid connect client configuration"


class ReferenceError(Error):
    message = "invalid connect reference"


class ClosedError(Error):
    message = "connect client is closed"


class TransportError(Error):
    message = "connect transport failed"


class TimeoutError(Error):
    message = "connect socket operation timed out"


class ResponseTooLargeError(Error):
    message = "connect response exceeds size limit"


class ResponseError(Error):
    message = "invalid connect response"


class HTTPError(Error):
    """A non-200 HTTP response. Only the numeric status is retained."""

    def __init__(self, status: int) -> None:
        self.status = status
        Exception.__init__(self, f"connect HTTP status {status}")
