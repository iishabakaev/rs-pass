import math
from queue import Queue
import unittest
from unittest.mock import patch

import rspass

from _server import MAX_RESPONSE, Server, TOKEN, respond


class ValidationTests(unittest.TestCase):
    def test_configuration_is_refused_before_network_and_redacts_input(self) -> None:
        endpoints = (
            "http://connect.example.invalid",
            "ftp://connect.example.invalid",
            "https://user:password@connect.example.invalid",
            "https://connect.example.invalid/",
            "https://connect.example.invalid/path",
            "https://connect.example.invalid?",
            "https://connect.example.invalid#",
            "https://connect.example.invalid?token=secret",
            "https://connect.example.invalid#secret",
            "https://connect.example.invalid:0",
            "https://connect.example.invalid:65536",
            "https://connect.example.invalid:invalid",
            "https://",
            "https://connect.example.invalid\n",
            " https://connect.example.invalid",
            "https://connect.example.invalid\x00",
            "https://[invalid",
            "https://[v1.secret]",
            "https://[::1]garbage",
            "https://[::1]:443garbage",
            "https://connect.example.invalid\\other",
            None,
            1,
        )
        with patch("socket.create_connection", side_effect=AssertionError("network attempted")):
            for endpoint in endpoints:
                with self.subTest(endpoint=endpoint), self.assertRaises(
                    rspass.ConfigurationError
                ) as caught:
                    rspass.Client(endpoint, TOKEN)
                self.assertNotIn(TOKEN, str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
            tokens = ("", "x" * 15, "x" * 65537, "rsst1-" + "x" * 20, "x" * 16 + " ",
                      "x" * 16 + "\t", "x" * 16 + "\n", "x" * 16 + "\x7f",
                      "x" * 16 + "пароль", None, 1)
            for token in tokens:
                with self.subTest(token_type=type(token).__name__), self.assertRaises(
                    rspass.ConfigurationError
                ):
                    rspass.Client("https://connect.example.invalid", token)
            for timeout in (0, -1, math.inf, -math.inf, math.nan, 1e100, 10**100,
                            True, "30", None):
                with self.subTest(timeout=timeout), self.assertRaises(rspass.ConfigurationError):
                    rspass.Client("https://connect.example.invalid", TOKEN, timeout=timeout)

    def test_literal_reference_validation_precedes_network(self) -> None:
        references = ("", ".", "..", "bad\nvalue", "bad\rvalue", "bad\x00value", "bad\x7f",
                      "bad\x85", "\ud800", None, 1)
        with rspass.Client("https://connect.example.invalid", TOKEN) as client:
            with patch("socket.create_connection", side_effect=AssertionError("network attempted")):
                for segment in references:
                    for position in range(3):
                        args = ["vault", "item", "password"]
                        args[position] = segment
                        with self.subTest(position=position, segment_type=type(segment).__name__):
                            with self.assertRaises(rspass.ReferenceError) as caught:
                                client.read(*args)
                            self.assertIsNone(caught.exception.__context__)
                            self.assertIsNone(caught.exception.__cause__)
                with self.assertRaises(rspass.ReferenceError):
                    client.fields("vault", "x" * 4092)
                with self.assertRaises(rspass.ReferenceError):
                    client.read("v", "я" * 2047, "xx")

    def test_combined_utf8_limit_and_token_boundaries_are_accepted(self) -> None:
        with Server(lambda request: respond(request)) as server:
            # The fixture's stdlib header parser otherwise caps a complete line at 64 KiB.
            with patch("http.client._MAXLINE", 128 * 1024):
                for token in ("x" * 16, "x" * 65536):
                    with rspass.Client(server.endpoint, token, allow_http=True) as client:
                        self.assertEqual(client.read("v", "я" * 2047, "f"), "secret")
            self.assertEqual(len(server.requests), 2)

    def test_strict_response_types_unicode_duplicates_and_trailing_data(self) -> None:
        bad_reads = (
            b"", b"null", b"[]", b'"secret"', b"{}", b'{"fields":{}}',
            b'{"value":null}', b'{"value":1}', b'{"value":true}', b'{"value":[]}',
            b'{"value":{}}', b'{"value":"first","value":"second"}',
            b'{"value":"secret","extra":"secret"}', b'{"value":"secret"} {}',
            b'{"value":"secret"} garbage', b'{"value":"\xff"}',
            b'{"value":"\\ud800"}', b'{"value":"\\udfff"}', b'{"value":NaN}',
            b'{"value":"raw\x01control"}', b'\xef\xbb\xbf{"value":"secret"}',
            b'{"value":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}",
        )
        bad_fields = (
            b'{"value":"secret"}', b'{"fields":null}', b'{"fields":[]}',
            b'{"fields":{"password":null}}', b'{"fields":{"password":3}}',
            b'{"fields":{"password":true}}', b'{"fields":{"password":{}}}',
            b'{"fields":{"password":[]}}',
            b'{"fields":{"password":"first","password":"second"}}',
            b'{"fields":{},"fields":{}}', b'{"fields":{},"extra":"secret"}',
            b'{"fields":{"\\ud800":"secret"}}',
            b'{"fields":{"password":"\\udfff"}}', b'{"fields":{}} null',
        )
        bodies = Queue()
        with Server(lambda request: respond(request, bodies.get_nowait())) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                for method, cases in ((client.read, bad_reads), (client.fields, bad_fields)):
                    args = ("vault", "item", "password") if method == client.read else ("vault", "item")
                    for index, body in enumerate(cases):
                        bodies.put(body)
                        with self.subTest(method=method.__name__, case=index):
                            with self.assertRaises(rspass.ResponseError) as caught:
                                method(*args)
                            for sensitive in (TOKEN, "password", "secret", "first", "second"):
                                self.assertNotIn(sensitive, str(caught.exception))
                                self.assertNotIn(sensitive, repr(caught.exception))
                            self.assertIsNone(caught.exception.__context__)
                            self.assertIsNone(caught.exception.__cause__)
                for body, expected in (
                    (b'{"fields":{}}', {}),
                    (b'{"fields":{"":"","astral":"\\ud83d\\udd10"}}', {"": "", "astral": "🔐"}),
                ):
                    bodies.put(body)
                    self.assertEqual(client.fields("vault", "item"), expected)

    def test_encoded_size_bound_for_declared_and_chunked_responses(self) -> None:
        prefix, suffix = b'{"value":"', b'"}'
        at_limit = prefix + b"x" * (MAX_RESPONSE - len(prefix) - len(suffix)) + suffix
        replies = Queue()
        with Server(lambda request: respond(request, **replies.get_nowait())) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                for chunked in (False, True):
                    replies.put({"body": at_limit, "chunked": chunked})
                    self.assertEqual(len(client.read("vault", "item", "password")),
                                     MAX_RESPONSE - len(prefix) - len(suffix))
                    replies.put({"body": at_limit + b" ", "chunked": chunked})
                    with self.assertRaises(rspass.ResponseTooLargeError):
                        client.read("vault", "item", "password")
                replies.put({"body": b"", "declared_length": MAX_RESPONSE + 1})
                with self.assertRaises(rspass.ResponseTooLargeError):
                    client.read("vault", "item", "password")

    def test_malformed_http_framing_never_returns_complete_or_partial_values(self) -> None:
        cases = (
            ([("Content-Encoding", "gzip"), ("Content-Length", "24")],
             b'{"value":"private-data"}'),
            ([("Content-Length", "invalid")], b'{"value":"private-data"}'),
            ([("Content-Length", "24"), ("Content-Length", "24")],
             b'{"value":"private-data"}'),
            ([("Content-Length", "100")], b'{"value":"private-data"}'),
            ([("Content-Length", "100")], b'{"value":"private'),
        )
        replies = Queue()

        def malformed(request):
            headers, body = replies.get_nowait()
            request.send_response(200)
            request.send_header("Connection", "close")
            for name, value in headers:
                request.send_header(name, value)
            request.end_headers()
            request.wfile.write(body)

        with Server(malformed) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                for index, case in enumerate(cases):
                    replies.put(case)
                    with self.subTest(case=index), self.assertRaises(rspass.ResponseError) as caught:
                        client.read("vault", "item", "password")
                    self.assertNotIn("private", str(caught.exception))
                    self.assertIsNone(caught.exception.__context__)
                    self.assertIsNone(caught.exception.__cause__)
                self.assertEqual(len(server.requests), len(cases))

    def test_client_and_http_errors_do_not_format_credentials_or_references(self) -> None:
        with Server(lambda request: respond(request, b"secret-body", status=403)) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                with self.assertRaises(rspass.HTTPError) as caught:
                    client.read("sensitive-vault", "sensitive-item", "sensitive-field")
                formats = (str(client), repr(client), f"{client}", f"{client!r}",
                           str(caught.exception), repr(caught.exception))
                for value in formats:
                    for sensitive in (server.endpoint, TOKEN, "secret-body", "sensitive-vault",
                                      "sensitive-item", "sensitive-field"):
                        self.assertNotIn(sensitive, value)
                self.assertEqual(caught.exception.status, 403)
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
