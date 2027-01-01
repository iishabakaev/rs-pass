"""Normal CLI rotation against a loopback target that can lose its commit response."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import rspass


ADAPTER = Path(__file__).resolve().parents[3] / "integrations/rotation/rotate.py"


class Target(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.send_response(204 if self.authenticated() else 401)
        self.end_headers()

    def do_PUT(self):
        if not self.authenticated():
            self.send_response(401)
        else:
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.credential = request["replacement"]
            self.server.writes.append(request["operation"])
            self.send_response(503 if self.server.lose_response else 204)
        self.end_headers()

    def authenticated(self):
        return self.headers.get("Authorization") == "Bearer " + self.server.credential


def exercise_rotation(test, work, executable, env, cli, vault, viewer_token):
    initial = "initial-api-credential"
    value_file = work / "fixture-value"
    value_file.write_text(initial)
    cli("add", "api_credential", "--title", "Rotation", "--from-file", f"secret={value_file}")
    cli("sync")
    item = next(row["id"] for row in json.loads(cli("list", "--json")) if row["title"] == "Rotation")
    editor_token = work / "rotation-token"
    cli("vault", "service-account", "create", "--name", "rotation", "--role", "editor", "--token-file", editor_token)
    journal = work / "rotation-state"
    journal.mkdir(mode=0o700)

    with ThreadingHTTPServer(("127.0.0.1", 0), Target) as api:
        api.credential = initial
        api.writes = []
        api.lose_response = True
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        adapter = [sys.executable, ADAPTER, "api", f"http://127.0.0.1:{api.server_port}/credential", "--allow-http-loopback"]

        def rotate(operation, token=editor_token, expected_failure=None):
            result = subprocess.run(
                [executable, "service", "rotate", "--token-file", token, "--vault-id", vault,
                 "--item", item, "--field", "secret", "--state-dir", journal, "--operation", str(operation),
                 "--", *adapter],
                env=env, cwd=work, capture_output=True, timeout=60, text=True,
            )
            test.assertNotIn(initial, result.stdout + result.stderr)
            test.assertNotIn(api.credential, result.stdout + result.stderr)
            test.assertEqual(result.returncode == 0, expected_failure is None, result.stderr)
            if expected_failure:
                test.assertIn(expected_failure, result.stderr)

        def relay():
            with rspass.DirectClient(editor_token.read_text()) as client:
                return client.read(vault, item, "secret")

        try:
            rotate(1, viewer_token, expected_failure="rotation requires vault write access")
            test.assertEqual(api.writes, [])
            rotate(1, expected_failure="rotation adapter failed")
            test.assertEqual(api.writes, [1])
            replacement = api.credential
            test.assertEqual(relay(), initial)
            for plaintext in [initial, replacement]:
                test.assertNotIn(plaintext.encode(), (journal / "rotation-v1").read_bytes())
            rotate(2, expected_failure="an earlier rotation must be retried")
            test.assertEqual(api.writes, [1])
            api.lose_response = False
            rotate(1)
            test.assertEqual(api.writes, [1])
            test.assertEqual(relay(), replacement)
            rotate(1)
            rotate(2)
            test.assertEqual(api.writes, [1, 2])
            test.assertNotEqual(api.credential, replacement)
            test.assertEqual(relay(), api.credential)
        finally:
            api.shutdown()
            thread.join()
