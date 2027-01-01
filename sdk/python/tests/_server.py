"""Local fixtures; the checked-in private key is exclusively a test credential."""

from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Empty, Queue
import ssl
from threading import Thread


TOKEN = "test-connect-client-token-only"
FIXTURES = Path(__file__).parent / "fixtures"
MAX_RESPONSE = 16 * 1024 * 1024


def respond(
    request: BaseHTTPRequestHandler,
    body: bytes = b'{"value":"secret"}',
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    declared_length: int | None = None,
    chunked: bool = False,
) -> None:
    request.send_response(status)
    request.send_header("Content-Type", "application/json")
    request.send_header("Connection", "close")
    if chunked:
        request.send_header("Transfer-Encoding", "chunked")
    else:
        length = len(body) if declared_length is None else declared_length
        request.send_header("Content-Length", str(length))
    for name, value in (headers or {}).items():
        request.send_header(name, value)
    request.end_headers()
    if chunked:
        for offset in range(0, len(body), 65536):
            chunk = body[offset : offset + 65536]
            request.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
        request.wfile.write(b"0\r\n\r\n")
    else:
        request.wfile.write(body)


class Server:
    def __init__(
        self,
        callback: Callable[[BaseHTTPRequestHandler], None],
        *,
        tls_certificate: str | None = None,
    ) -> None:
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.errors: Queue[Exception] = Queue()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                owner.requests.append((self.command, self.path, dict(self.headers)))
                try:
                    callback(self)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    pass  # Clients intentionally close refused or timed-out responses.
                except Exception as error:
                    owner.errors.put(error)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls_certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(
                FIXTURES / tls_certificate, FIXTURES / "test-only-key.pem"
            )
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        scheme = "https" if tls_certificate else "http"
        self.endpoint = f"{scheme}://127.0.0.1:{self.server.server_port}"
        self.thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})

    def __enter__(self) -> "Server":
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        if self.thread.is_alive():
            raise AssertionError("fixture server did not stop")
        try:
            error = self.errors.get_nowait()
        except Empty:
            return
        raise AssertionError("fixture handler failed") from error
