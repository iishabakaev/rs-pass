"""A real owner grants and revokes a Python process on a temporary loopback relay."""

from contextlib import closing
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener
from uuid import uuid4

import rspass


class RelayRead(unittest.TestCase):
    def test_read_refresh_revoke_and_close(self):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            binaries = Path(os.environ["RS_PASS_SDK_TEST_BIN"])
            exe = ".exe" if os.name == "nt" else ""
            env = {k: v for k, v in os.environ.items() if not k.startswith("RS_PASS_")}
            env["RS_PASS_DATA_DIR"] = str(work)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                address = f"127.0.0.1:{sock.getsockname()[1]}"
            url = f"http://{address}"
            server = subprocess.Popen(
                [binaries / f"rs-pass-server{exe}"],
                cwd=work,
                env={**env, "RS_PASS_SERVER_LISTEN": address,
                     "RS_PASS_SERVER_DATABASE_URL": str(work / "relay.db")},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                self.wait_for_health(server, url)
                self.owner_reads(work, binaries / f"rs-pass{exe}", env, url)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

    def wait_for_health(self, server, url):
        opener = build_opener(ProxyHandler({}))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            self.assertIsNone(server.poll(), "local relay exited during startup")
            try:
                with opener.open(url + "/v1/health", timeout=1) as response:
                    if response.status == 200:
                        return
            except (URLError, TimeoutError):
                time.sleep(0.025)
        self.fail("local relay did not become healthy")

    def owner_reads(self, work, executable, env, url):
        master = "local-integration-master"
        key = ""

        def cli(*args, value=None):
            lines = [master]
            if key:
                lines.append(key)
            if value is not None:
                lines.append(value)
            result = subprocess.run(
                [executable, "--password-stdin", "--no-keystore", "--vault", work / "owner.vault", *args],
                cwd=work, env=env, input="\n".join(lines) + "\n", text=True,
                capture_output=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, f"owner {args[0]} failed")
            return result.stdout

        # The CLI prints the kit once. No test output contains kit or token data.
        key = re.search(r"RP1-[A-Z0-9-]+", cli("init"))[0]
        title = "Build / 100%"
        cli("add", "login", "--title", title, value="temporary first value")
        cli("sync", "attach", "--server", url)
        vault = json.loads(cli("sync", "status", "--json"))["vault"]
        tokenfile = work / "grant"
        cli("vault", "service-account", "create", "--name", "sdk-test", "--token-file", tokenfile)
        token = tokenfile.read_text().strip()
        self.other_sdk_reads(env, tokenfile, vault, title, "temporary first value")
        with self.assertRaises(rspass.DirectError):
            rspass.DirectClient("invalid-private-token")
        with rspass.DirectClient(token) as client:
            self.assertEqual(client.vaults(), (vault,))
            self.assertEqual(client.read(vault, title, "password"), "temporary first value")
            for reference in [(str(uuid4()), title, "password"), (vault, title, "missing-private-field")]:
                with self.assertRaises(rspass.ReferenceError) as failure:
                    client.read(*reference)
                self.assertIsNone(failure.exception.__context__)
            cli("edit", title, "--secret", "password", value="changed value")
            cli("sync")
            # A damaged relay backup must never release the previously cached password.
            with closing(sqlite3.connect(work / "relay.db")) as db:
                row, original = db.execute(
                    "SELECT rowid, frame FROM frames ORDER BY vault_seq DESC LIMIT 1"
                ).fetchone()
                with db:
                    db.execute("UPDATE frames SET frame = ? WHERE rowid = ?", (b"", row))
                try:
                    with self.assertRaises(rspass.DirectError):
                        client.read(vault, title, "password")
                    with rspass.DirectClient(token) as fresh, self.assertRaises(rspass.DirectError):
                        fresh.read(vault, title, "password")
                    self.other_sdk_reads(env, tokenfile, vault, title, "#failure")
                finally:
                    with db:
                        db.execute("UPDATE frames SET frame = ? WHERE rowid = ?", (original, row))
            self.assertEqual(client.read(vault, title, "password"), "changed value")
            self.other_sdk_reads(env, tokenfile, vault, title, "changed value")
            if os.getenv("RS_PASS_TEST_GO_SDK"):
                from rotation_fixture import exercise_rotation

                exercise_rotation(self, work, executable, env, cli, vault, tokenfile)
            cli("vault", "service-account", "remove", "sdk-test")
            self.other_sdk_reads(env, tokenfile, vault, title, "#failure")
            with self.assertRaises(rspass.DirectError) as failure:
                client.read(vault, title, "password")
            self.assertIsNone(failure.exception.__context__)
            self.assertEqual(str(failure.exception), "direct relay read failed")
            with rspass.DirectClient(token) as fresh:
                with self.assertRaises(rspass.DirectError):
                    fresh.read(vault, title, "password")
        client.close()
        with self.assertRaises(rspass.ClosedError):
            client.read(vault, title, "password")

    def other_sdk_reads(self, env, tokenfile, vault, item, expected):
        if not (go := os.getenv("RS_PASS_TEST_GO_SDK")):
            return
        script = Path(__file__).resolve().parents[2] / "javascript/tests_direct/relay.mjs"
        settings = {
            **env, "RS_PASS_TEST_WASM_JS": os.environ["RS_PASS_TEST_WASM_JS"],
            "RS_PASS_TEST_TOKEN_FILE": str(tokenfile), "RS_PASS_TEST_VAULT": vault,
            "RS_PASS_TEST_ITEM": item, "RS_PASS_TEST_EXPECT": expected,
        }
        for language, command in [
            ("Go", [go, "-test.run", "^TestLocalRelay$", "-test.v"]),
            ("JavaScript/WASM", [os.environ["RS_PASS_TEST_NODE"], script]),
        ]:
            result = subprocess.run(command, env=settings, capture_output=True, timeout=30, text=True)
            self.assertEqual(result.returncode, 0, f"{language} direct SDK failed ({expected}): {result.stdout}\n{result.stderr}")
