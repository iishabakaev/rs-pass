"""Exercise the production psql adapter against an isolated local PostgreSQL."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4


class PostgresRotation(unittest.TestCase):
    def test_role_password_change_and_repeat(self):
        docker = shutil.which("docker")
        self.assertIsNotNone(docker, "a locally running Docker service is required")
        image = os.environ.get("RS_PASS_ROTATION_POSTGRES_IMAGE", "postgres:18.6")
        name = f"rspass-test-rotation-{uuid4().hex}"
        initial, replacement = "local-test-initial", "RotationReplacement" + "884466220099775533211"
        result = subprocess.run(
            [docker, "run", "--detach", "--rm", "--pull=never", "--network=none", "--name", name,
             "--env", f"POSTGRES_PASSWORD={initial}", "--env", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
             image],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, "start the pinned local PostgreSQL image first")
        self.addCleanup(subprocess.run, [docker, "stop", "--time", "1", name],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)

        def verify(credential):
            return subprocess.run(
                [docker, "exec", "--env", f"PGPASSWORD={credential}", name, "psql", "-X", "-w",
                 "--host=127.0.0.1", "--username=postgres", "--dbname=postgres", "--command=SELECT 1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, check=False,
            ).returncode == 0

        deadline = time.monotonic() + 20
        while not verify(initial):
            if time.monotonic() >= deadline:
                self.fail("fixture PostgreSQL did not start")
            time.sleep(0.1)
        self.assertFalse(verify(replacement), "fixture must require password authentication")
        with tempfile.TemporaryDirectory() as directory:
            psql = Path(directory) / "psql"
            psql.write_text(
                f"#!{sys.executable}\nimport os, sys\n"
                f"os.execv({docker!r}, [{docker!r}, 'exec', '-i', '--env', 'PGSSLMODE=disable', "
                f"{name!r}, 'psql', *sys.argv[1:]])\n"
            )
            psql.chmod(0o700)
            adapter = Path(__file__).resolve().parents[1] / "rotate.py"
            command = [
                sys.executable, adapter, "postgres", "--psql", psql, "--host", "127.0.0.1",
                "--database", "postgres", "--user", "postgres", "--allow-insecure-loopback",
            ]
            job = json.dumps({"operation": 1, "current": initial, "replacement": replacement})
            for _ in range(2):
                result = subprocess.run(command, input=job, text=True, capture_output=True,
                                        timeout=45, check=False)
                self.assertEqual(result.returncode, 0, "PostgreSQL adapter failed")
                self.assertEqual(result.stdout + result.stderr, "")
                self.assertTrue(verify(replacement))
                self.assertFalse(verify(initial))
