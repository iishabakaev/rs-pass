from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Event
import unittest

import rspass

from _server import FIXTURES, Server, TOKEN, respond


class TransportTests(unittest.TestCase):
    def test_classical_tls_never_receives_the_client_token(self) -> None:
        server = Server(respond, tls_certificate="test-server.pem")
        server.server.socket.context.set_groups("X25519")
        with server, rspass.Client(server.endpoint, TOKEN, ca_file=FIXTURES / "test-ca.pem") as client:
            with self.assertRaises(rspass.TransportError):
                client.read("vault", "item", "password")
            self.assertEqual(server.requests, [])

    def test_custom_ca_is_loaded_at_construction_and_default_roots_refuse_it(self) -> None:
        def verify_handshake(request):
            self.assertEqual(request.connection.version(), "TLSv1.3")
            self.assertEqual(request.connection.group(), "X25519MLKEM768")
            respond(request)

        with Server(verify_handshake, tls_certificate="test-server.pem") as server:
            with rspass.Client(server.endpoint, TOKEN) as client:
                with self.assertRaises(rspass.TransportError) as caught:
                    client.read("vault", "item", "password")
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
            with TemporaryDirectory() as directory:
                ca_file = Path(directory) / "ca.pem"
                ca_file.write_bytes((FIXTURES / "test-ca.pem").read_bytes())
                with rspass.Client(server.endpoint, TOKEN, ca_file=ca_file) as client:
                    ca_file.unlink()
                    self.assertEqual(client.read("vault", "item", "password"), "secret")
            self.assertEqual(len(server.requests), 1)

    def test_custom_ca_does_not_bypass_hostname_verification(self) -> None:
        with Server(lambda request: respond(request), tls_certificate="test-wrong-host.pem") as server:
            with rspass.Client(server.endpoint, TOKEN, ca_file=FIXTURES / "test-ca.pem") as client:
                with self.assertRaises(rspass.TransportError) as caught:
                    client.read("vault", "item", "password")
                self.assertNotIn(server.endpoint, str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
            self.assertEqual(server.requests, [])

    def test_unreadable_or_invalid_ca_uses_configuration_error_without_path(self) -> None:
        for path in (FIXTURES / "missing-sensitive-path.pem", FIXTURES / "test-only-key.pem"):
            with self.subTest(path=path.name), self.assertRaises(rspass.ConfigurationError) as caught:
                rspass.Client("https://connect.example.invalid", TOKEN, ca_file=path)
            self.assertNotIn(str(path), str(caught.exception))
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)

    def test_socket_timeout_applies_to_headers_and_body(self) -> None:
        for stage in ("headers", "body"):
            ready, release = Event(), Event()

            def stall(request):
                if stage == "body":
                    request.send_response(200)
                    request.send_header("Content-Length", "100")
                    request.end_headers()
                    request.wfile.write(b'{"value":"')
                    request.wfile.flush()
                ready.set()
                release.wait(5)

            with self.subTest(stage=stage), Server(stall) as server:
                with rspass.Client(server.endpoint, TOKEN, allow_http=True, timeout=0.1) as client:
                    with ThreadPoolExecutor(max_workers=1) as worker:
                        future = worker.submit(client.read, "vault", "item", "password")
                        try:
                            self.assertTrue(ready.wait(5))
                            with self.assertRaises(rspass.TimeoutError) as caught:
                                future.result(timeout=3)
                            self.assertIsNone(caught.exception.__context__)
                            self.assertIsNone(caught.exception.__cause__)
                            self.assertNotIn(server.endpoint, str(caught.exception))
                        finally:
                            release.set()

    def test_transport_refusal_does_not_retry_or_expose_os_details(self) -> None:
        def abort(request):
            request.connection.shutdown(socket.SHUT_RDWR)
            request.connection.close()

        with Server(abort) as server:
            with rspass.Client(server.endpoint, TOKEN, allow_http=True) as client:
                with self.assertRaises(rspass.TransportError) as caught:
                    client.read("vault", "item", "password")
            self.assertNotIn(server.endpoint, str(caught.exception))
            self.assertNotIn("Remote end closed connection", str(caught.exception))
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertEqual(len(server.requests), 1)
