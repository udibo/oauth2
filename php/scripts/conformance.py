"""Run the shared runner and verify the PHP process contract before every run."""
import json
import os
import subprocess
import sys
import tempfile
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

opener = build_opener(ProxyHandler({}))
log = tempfile.NamedTemporaryFile()
process = subprocess.Popen(["php", "conformance/server.php", "--exit-with-stdin", *sys.argv[1:]],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
try:
    line = process.stdout.readline()
    if not line.startswith("Listening on http://127.0.0.1:"):
        raise RuntimeError(line)
    url = line.strip().split()[-1]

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
    with subprocess.Popen(process.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
        try:
            address = peer.stdout.readline()
            if not address.startswith("Listening on http://127.0.0.1:"):
                raise RuntimeError(address)
            subprocess.run(["node", "../conformance/runner/src/cli.ts", "--lang", "php",
                            "--target", address.strip().split()[-1], "--client-target", url], check=True)
        finally:
            peer.stdin.close()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill()
                raise
        if peer.returncode:
            raise RuntimeError(f"Pairing server exited with {peer.returncode}")
    subprocess.run(["node", "scripts/identity.ts", url], check=True,
                   env={**os.environ, "CONFORMANCE_HARNESS_LOG": log.name})
finally:
    process.stdin.close()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    finally:
        if sys.exc_info()[0]:
            with open(log.name, encoding="utf-8", errors="replace") as written:
                sys.stderr.write(written.read())
    if process.returncode:
        raise RuntimeError(f"Harness exited with {process.returncode}")
