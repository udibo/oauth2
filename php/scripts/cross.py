"""Exercise both PHP/TypeScript pairings, using the server's ledger."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import subprocess

@contextmanager
def harness(command, cwd, stderr=None):
    with subprocess.Popen([*command, "--exit-with-stdin"], cwd=cwd, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=stderr, text=True) as child:
        try:
            line = child.stdout.readline()
            if not line.startswith("Listening on http://127.0.0.1:"):
                raise RuntimeError(f"Harness failed to start: {line}")
            yield line.strip().split()[-1]
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
        if child.returncode:
            raise RuntimeError(f"Harness exited with {child.returncode}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sqlite", action="store_true")
    parser.add_argument("--reports", type=Path, required=True)
    args = parser.parse_args()
    args.reports.mkdir(parents=True, exist_ok=True)
    php = ["php", "conformance/server.php"]
    if args.sqlite:
        php.append("--sqlite")
    results = []
    for server, name in [("typescript", "harness"), ("php", "client-harness")]:
        with harness(php, ".") as port, harness(["node", f"conformance/{name}.ts"], "../typescript") as reference:
            target, client = (reference, port) if server == "typescript" else (port, reference)
            report = args.reports.resolve() / f"{server}-server.xml"
            results.append(subprocess.run([
                "node", "../conformance/runner/src/cli.ts", "--lang", server,
                "--target", target, "--client-target", client, "--junit", str(report)
            ]).returncode)
    if any(results):
        raise SystemExit(1)

if __name__ == "__main__":
    main()
