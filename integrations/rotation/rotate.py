#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Target adapters for rs-pass service rotate."""

import argparse
import json
import re
import ssl
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def api(args, job):
    url = urlsplit(args.endpoint)
    loopback = url.hostname in ("127.0.0.1", "localhost", "::1")
    if not (url.scheme == "https" or args.allow_http_loopback and url.scheme == "http" and loopback):
        return False
    if url.hostname is None or url.username is not None or url.fragment:
        return False
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=args.ca)), NoRedirect())

    def call(method, credential, body=None):
        if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", credential):
            raise ValueError
        headers = {"Authorization": f"Bearer {credential}", "Content-Type": "application/json"}
        request = Request(args.endpoint, data=body, method=method, headers=headers)
        try:
            with opener.open(request, timeout=8) as response:
                return response.status
        except HTTPError as error:
            error.close()
            return error.code

    current, replacement = job["current"], job["replacement"]
    result = call("GET", replacement)
    if result == 204:
        return call("GET", current) == 401
    if result != 401 or call("GET", current) != 204:
        return False
    body = json.dumps({"replacement": replacement, "operation": job["operation"]}).encode()
    return call("PUT", current, body) == 204 and call("GET", replacement) == 204 and call("GET", current) == 401


def postgres(args, job):
    if not args.psql.startswith("/") or not re.fullmatch(r"[a-zA-Z0-9_.:-]+", args.host):
        return False
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+", name) for name in [args.database, args.user]):
        return False
    if not 1 <= args.port <= 65535:
        return False
    if args.allow_http_loopback and args.host not in ("127.0.0.1", "localhost", "::1"):
        return False
    current, replacement = job["current"], job["replacement"]
    if any(c in current for c in "\x00\r\n"):
        return False
    options = [
        args.psql, "-X", "-q", "--password", "--set=ON_ERROR_STOP=1",
        f"--host={args.host}", f"--port={args.port}", f"--username={args.user}", f"--dbname={args.database}",
    ]
    env = {
        "PGPASSFILE": "/dev/null", "PGCONNECT_TIMEOUT": "5",
        "PGSSLMODE": "disable" if args.allow_http_loopback else "verify-full",
        "PGCHANNELBINDING": "prefer" if args.allow_http_loopback else "require",
        "PGSSLROOTCERT": args.ca or "system",
        "PGGSSENCMODE": "disable",
    }

    def psql(value, option, script=""):
        return subprocess.run(
            [*options, option], input=f"{value}\n{script}".encode(), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=8, start_new_session=True, check=False,
        ).returncode == 0

    def verify(value):
        return psql(value, "--command=SELECT 1")

    if verify(replacement):
        return not verify(current)
    if not verify(current):
        return False
    changed = psql(current, "--file=-", f"\\password\n{replacement}\n{replacement}\n")
    return changed and verify(replacement) and not verify(current)


def main():
    parser = argparse.ArgumentParser()
    targets = parser.add_subparsers(dest="target", required=True)
    api_parser = targets.add_parser("api")
    api_parser.add_argument("endpoint")
    api_parser.add_argument("--allow-http-loopback", action="store_true")
    postgres_parser = targets.add_parser("postgres")
    postgres_parser.add_argument("--psql", required=True)
    postgres_parser.add_argument("--host", required=True)
    postgres_parser.add_argument("--port", type=int, default=5432)
    postgres_parser.add_argument("--database", required=True)
    postgres_parser.add_argument("--user", required=True)
    postgres_parser.add_argument("--allow-insecure-loopback", dest="allow_http_loopback", action="store_true")
    for target in (api_parser, postgres_parser):
        target.add_argument("--ca")
    args = parser.parse_args()
    try:
        job = json.loads(sys.stdin.buffer.read(128 * 1024))
        if not (isinstance(job["operation"], int) and isinstance(job["current"], str)
                and re.fullmatch(r"[A-Za-z0-9]{40}", job["replacement"])):
            return 1
        return 0 if {"api": api, "postgres": postgres}[args.target](args, job) else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
