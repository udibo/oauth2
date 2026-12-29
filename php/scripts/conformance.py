"""Run the shared runner and verify the PHP process contract before every run."""
import json
import os
import subprocess
import sys
import tempfile
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

from cross import harness

opener = build_opener(ProxyHandler({}))
php = ["php", "conformance/server.php", *sys.argv[1:]]


def run(url, log):
    def call(path, status, data=None):
        request = Request(url + path, None if data is None else json.dumps(data).encode(),
                          {"Content-Type": "application/json"})
        try:
            response = opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            if response.status != status:
                raise RuntimeError((path, response.status, response.read()))
            return json.load(response) if status != 204 else None

    if call("/token", 503) != {"error": "not_seeded"}:
        raise RuntimeError("Harness already seeded")
    call("/__conformance/reset", 400, {"options": {"unsupported": True}})
    call("/__conformance/reset", 204, {"clock": 42, "random": {"seed": "example"}})
    if call("/__conformance/clock", 200, {"advance": 1}) != {"now": 43}:
        raise RuntimeError("Clock lost across requests")
    for args in [["--target", url], ["--client-target", url], ["--bff-target", url]]:
        subprocess.run(["node", "../conformance/runner/src/cli.ts", "--lang", "php", *args], check=True)
    # Both synchronous modes need a separate process for the server side of a pairing.
    with harness(php, ".") as peer:
        subprocess.run(["node", "../conformance/runner/src/cli.ts", "--lang", "php",
                        "--target", peer, "--client-target", url], check=True)
    subprocess.run(["node", "scripts/identity.ts", url], check=True,
                   env={**os.environ, "CONFORMANCE_HARNESS_LOG": log})


with tempfile.NamedTemporaryFile() as log:
    try:
        with harness(php, ".", log) as address:
            run(address, log.name)
    except BaseException:
        with open(log.name, encoding="utf-8", errors="replace") as written:
            sys.stderr.write(written.read())
        raise
