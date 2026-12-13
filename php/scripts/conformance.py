"""Run the shared runner and verify the PHP process contract before every run."""
import json
import subprocess
import sys
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

opener = build_opener(ProxyHandler({}))
process = subprocess.Popen(["php", "conformance/server.php", "--exit-with-stdin", *sys.argv[1:]],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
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
    for args in [["--target", url], ["--client-target", url], ["--bff-target", url],
                 ["--target", url, "--client-target", url]]:
        subprocess.run(["node", "../conformance/runner/src/cli.ts", "--lang", "php", *args], check=True)
    subprocess.run(["node", "scripts/identity.ts", url], check=True)
finally:
    process.stdin.close()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    if process.returncode:
        raise RuntimeError(f"Harness exited with {process.returncode}")
