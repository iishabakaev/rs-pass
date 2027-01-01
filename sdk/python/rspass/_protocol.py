"""Validation and bounded JSON decoding for the existing connect routes."""

import ipaddress
import json
import math
import threading
import unicodedata
from urllib.parse import quote, urlsplit

from ._errors import ConfigurationError, ReferenceError, ResponseError

MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def origin(endpoint: str, allow_http: bool) -> tuple[str, str, int] | None:
    # urlsplit strips some controls; reject them before parsing.
    if not isinstance(endpoint, str) or any(
        character.isspace() or unicodedata.category(character) == "Cc"
        for character in endpoint
    ):
        return None
    if "?" in endpoint or "#" in endpoint or "\\" in endpoint:
        return None
    try:
        parsed = urlsplit(endpoint)
        host = parsed.hostname
        if (
            parsed.scheme not in ("https", "http")
            or (parsed.scheme == "http" and not allow_http)
            or parsed.path
            or "@" in parsed.netloc
            or not host
            or "%" in host
            or parsed.netloc.endswith(":")
        ):
            return None
        port = parsed.port
        if port == 0:
            return None
        if parsed.netloc.startswith("["):
            ipaddress.IPv6Address(host)
            if parsed.netloc.partition("]")[2] not in ("", ":" + str(port)):
                return None
        host = host.encode("idna").decode("ascii")
        return parsed.scheme, host, port or (443 if parsed.scheme == "https" else 80)
    except (UnicodeError, ValueError):
        return None


def _valid_timeout(timeout: float) -> bool:
    if type(timeout) not in (int, float):
        return False
    try:
        return 0 < timeout <= threading.TIMEOUT_MAX and math.isfinite(timeout)
    except OverflowError:
        return False


def configuration(endpoint: str, token: str, timeout: float, allow_http: bool):
    parsed = origin(endpoint, allow_http)
    if (
        parsed is None
        or type(allow_http) is not bool
        or not _valid_timeout(timeout)
        or not isinstance(token, str)
        or not 16 <= len(token) <= 65536
        or token.startswith("rsst1-")
        or any(not "!" <= character <= "~" for character in token)
    ):
        raise ConfigurationError()
    return parsed


def request_path(segments: tuple[str, ...]) -> str:
    valid = True
    size = 0
    encoded = []
    for segment in segments:
        if (
            not isinstance(segment, str)
            or not segment
            or segment in (".", "..")
            or any(unicodedata.category(character) == "Cc" for character in segment)
        ):
            valid = False
            break
        try:
            size += len(segment.encode("utf-8"))
            if size > 4096:
                valid = False
                break
            encoded.append(quote(segment, safe="", encoding="utf-8", errors="strict"))
        except UnicodeError:
            valid = False
            break
    if not valid:
        raise ReferenceError()
    return "/v1/secrets/" + "/".join(encoded)


class _InvalidJSON(ValueError):
    pass


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJSON()
        result[key] = value
    return result


def _constant(_):
    raise _InvalidJSON()


def _valid_string(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def decode_response(body: bytes, property_name: str) -> str | dict[str, str]:
    invalid = False
    try:
        value = json.loads(
            body.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant
        )
    except (ValueError, UnicodeError, RecursionError):
        invalid = True
    # Raise outside the handler so raw JSON exceptions cannot survive in __context__.
    if invalid:
        raise ResponseError()
    if type(value) is not dict or set(value) != {property_name}:
        raise ResponseError()
    result = value[property_name]
    if property_name == "value":
        valid = _valid_string(result)
    else:
        valid = type(result) is dict and all(
            _valid_string(key) and _valid_string(item) for key, item in result.items()
        )
    if not valid:
        raise ResponseError()
    return result
