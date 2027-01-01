from concurrent.futures import ThreadPoolExecutor
import json
from queue import Queue
from threading import Event
import unittest
from unittest.mock import patch

import rspass

from _server import Server, TOKEN, respond


class ReadTests(unittest.TestCase):
    def test_literal_segments_and_exact_complete_values(self) -> None:
        values = {"password": " \nпароль\t ", "empty": "", "custom / %": "literal"}
        calls = 0

        def reply(request):
            nonlocal calls
            calls += 1
            payload = {"value": values["password"]} if calls == 1 else {"fields": values}
            respond(request, json.dumps(payload).encode())

        with Server(reply) as server, rspass.Client(
            server.endpoint, TOKEN, allow_http=True
        ) as client:
            self.assertEqual(
                client.read("vault", "DB/prod %2F?#", "password/%"), values["password"]
            )
            self.assertEqual(client.fields("vault", "DB/prod %2F?#"), values)
            self.assertEqual(
                [entry[1] for entry in server.requests],
                [
                    "/v1/secrets/vault/DB%2Fprod%20%252F%3F%23/password%2F%25",
                    "/v1/secrets/vault/DB%2Fprod%20%252F%3F%23",
                ],
            )
            for method, _, headers in server.requests:
                self.assertEqual(method, "GET")
                self.assertEqual(headers["Authorization"], "Bearer " + TOKEN)
                self.assertEqual(headers["Accept"], "application/json")

    def test_fresh_reads_and_non_200_never_return_stale_or_retry(self) -> None:
        replies = Queue()
        with Server(lambda request: respond(request, **replies.get_nowait())) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                for value in ("old", "changed", ""):
                    replies.put({"body": json.dumps({"value": value}).encode()})
                    self.assertEqual(client.read("vault", "item", "password"), value)
                statuses = (201, 204, 400, 401, 403, 404, 429, 500, 503)
                for status in statuses:
                    replies.put({"body": b'{"value":"must-not-escape"}', "status": status})
                    with self.subTest(status=status), self.assertRaises(rspass.HTTPError) as caught:
                        client.read("vault", "item", "password")
                    self.assertEqual(caught.exception.status, status)
                self.assertEqual(len(server.requests), 3 + len(statuses))

    def test_redirects_never_forward_token_or_read_error_body(self) -> None:
        for status in (301, 302, 303, 307, 308):
            for location_kind in ("same", "other", "downgrade"):
                with self.subTest(status=status, location=location_kind):
                    ready, release, done = Event(), Event(), Event()
                    with Server(lambda request: respond(request)) as target:
                        def redirect(request):
                            location = (
                                "/other" if location_kind == "same" else target.endpoint
                            )
                            request.send_response(status)
                            request.send_header("Location", location)
                            request.send_header("Content-Length", "1000000")
                            request.end_headers()
                            request.wfile.flush()
                            ready.set()
                            release.wait(5)

                        certificate = "test-server.pem" if location_kind == "downgrade" else None
                        with Server(redirect, tls_certificate=certificate) as source:
                            options = {"allow_http": True}
                            if certificate:
                                from _server import FIXTURES
                                options["ca_file"] = FIXTURES / "test-ca.pem"
                            with rspass.Client(source.endpoint, TOKEN, **options) as client:
                                def read_status():
                                    try:
                                        client.read("vault", "item", "password")
                                    except rspass.HTTPError as error:
                                        return error.status
                                    finally:
                                        done.set()
                                with ThreadPoolExecutor(max_workers=1) as worker:
                                    future = worker.submit(read_status)
                                    try:
                                        self.assertTrue(ready.wait(5))
                                        self.assertTrue(done.wait(2), "client read refused body")
                                        self.assertEqual(future.result(timeout=1), status)
                                    finally:
                                        release.set()
                            self.assertEqual(len(source.requests), 1)
                            self.assertEqual(target.requests, [])

    def test_concurrent_calls_have_independent_connections_and_close_admission(self) -> None:
        entered = Queue()
        release = Event()

        def reply(request):
            entered.put(request.path)
            release.wait(5)
            respond(request, json.dumps({"value": request.path.rsplit("/", 1)[1]}).encode())

        with Server(reply) as server:
            client = rspass.Client(server.endpoint, TOKEN, allow_http=True)
            with ThreadPoolExecutor(max_workers=2) as workers:
                first = workers.submit(client.read, "vault", "item", "first")
                second = workers.submit(client.read, "vault", "item", "second")
                try:
                    entered.get(timeout=5)
                    entered.get(timeout=5)
                    client.close()
                    client.close()
                    with self.assertRaises(rspass.ClosedError):
                        client.read("vault", "item", "late")
                    with self.assertRaises(rspass.ClosedError):
                        client.fields("vault", "item")
                finally:
                    release.set()
                self.assertEqual(first.result(timeout=5), "first")
                self.assertEqual(second.result(timeout=5), "second")
            self.assertEqual(len(server.requests), 2)

    def test_environment_proxy_and_netrc_do_not_change_authenticated_request(self) -> None:
        with Server(lambda request: respond(request)) as trap:
            with Server(lambda request: respond(request)) as server:
                environment = {
                    "http_proxy": trap.endpoint,
                    "https_proxy": trap.endpoint,
                    "HTTP_PROXY": trap.endpoint,
                    "HTTPS_PROXY": trap.endpoint,
                    "ALL_PROXY": trap.endpoint,
                    "all_proxy": trap.endpoint,
                    "NO_PROXY": "",
                    "no_proxy": "",
                    "NETRC": "must-not-be-read",
                }
                with patch.dict("os.environ", environment), patch(
                    "netrc.netrc", side_effect=AssertionError("netrc consulted")
                ), rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                    self.assertEqual(client.read("vault", "item", "password"), "secret")
                self.assertEqual(trap.requests, [])
                self.assertEqual(len(server.requests), 1)

    def test_context_manager_disables_later_reads(self) -> None:
        with Server(lambda request: respond(request)) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                self.assertEqual(client.read("vault", "item", "password"), "secret")
            with self.assertRaises(rspass.ClosedError):
                client.read("vault", "item", "password")
            self.assertEqual(len(server.requests), 1)
