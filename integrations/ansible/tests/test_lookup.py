# SPDX-License-Identifier: MPL-2.0
"""Exercise the source lookup through an existing Ansible controller."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SDK = ROOT / "sdk/python"
sys.path.insert(0, str(SDK / "tests"))

from _server import FIXTURES, TOKEN, Server, respond


VALUE = "  {{ deliberately_undefined }}\n"
REJECTED_BODY = "test-secret-from-rejected-response"
QUERY_PATH = "/v1/secrets/Equipe%20R%26D/db%2Fprimary/%25secret"
EMPTY_PATH = "/v1/secrets/Equipe%20R%26D/db%2Fprimary/empty"
MISSING_PATH = "/v1/secrets/Equipe%20R%26D/db%2Fprimary/missing"


class LookupTests(unittest.TestCase):
    def test_ansible_reads_literal_data_and_reports_fixed_failures(self):
        def serve(request):
            if request.path == QUERY_PATH:
                respond(request, json.dumps({"value": VALUE}).encode())
            elif request.path == EMPTY_PATH:
                respond(request, b'{"value":""}')
            else:
                respond(request, REJECTED_BODY.encode(), status=404)

        with tempfile.TemporaryDirectory() as directory, Server(
            serve, tls_certificate="test-server.pem"
        ) as server:
            folder = Path(directory)
            config = folder / "ansible.cfg"
            config.write_text("[defaults]\n", encoding="utf-8")
            env = {
                "PATH": os.environ["PATH"],
                "HOME": directory,
                "ANSIBLE_CONFIG": str(config),
                "ANSIBLE_LOOKUP_PLUGINS": str(ROOT / "integrations/ansible/lookup_plugins"),
                "ANSIBLE_NOCOLOR": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": str(SDK),
                "RS_PASS_CONNECT_CA_FILE": str(FIXTURES / "test-ca.pem"),
                "RS_PASS_CONNECT_ENDPOINT": server.endpoint,
                "RS_PASS_CONNECT_TOKEN": TOKEN,
                "RS_PASS_TEST_EXPECTED": VALUE,
            }

            success = run_playbook(folder, env, """
    - name: Check the lookup and query forms
      ansible.builtin.assert:
        that:
          - lookup('rs_pass_connect', 'Equipe R&D', 'db/primary', 'empty') == ''
          - query('rs_pass_connect', 'Equipe R&D', 'db/primary', '%secret')
            == [lookup('ansible.builtin.env', 'RS_PASS_TEST_EXPECTED')]
      no_log: true
""")
            self.assertEqual(success.returncode, 0, success.stdout)
            self.assertNotIn("deliberately_undefined", success.stdout)

            # Ansible must expose the fixed diagnostic without exposing the body or token.
            failure = run_playbook(folder, env, """
    - name: Read a missing field
      ansible.builtin.assert:
        that:
          - query('rs_pass_connect', 'Equipe R&D', 'db/primary', 'missing') == []
""")
            self.assertNotEqual(failure.returncode, 0, failure.stdout)
            self.assertIn("connect HTTP status 404", failure.stdout)
            self.assertNotIn(REJECTED_BODY, failure.stdout)
            self.assertNotIn(TOKEN, failure.stdout)

        self.assertEqual(
            [
                (method, path, headers.get("Authorization"))
                for method, path, headers in server.requests
            ],
            [
                ("GET", EMPTY_PATH, f"Bearer {TOKEN}"),
                ("GET", QUERY_PATH, f"Bearer {TOKEN}"),
                ("GET", MISSING_PATH, f"Bearer {TOKEN}"),
            ],
        )


def run_playbook(folder, env, tasks):
    playbook = folder / "lookup.yml"
    playbook.write_text(
        "- hosts: localhost\n  gather_facts: false\n  tasks:\n" + tasks,
        encoding="utf-8",
    )
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)],
        cwd=folder,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
