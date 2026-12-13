"""Run TypeScript and PHP with independent stores under the shared differential runner."""
import subprocess
import sys

from cross import harness


def main():
    with (harness(["php", "conformance/server.php"], ".") as port,
          harness(["node", "conformance/harness.ts"], "../typescript") as reference):
        return subprocess.run([
            "node", "../conformance/runner/src/differential-cli.ts",
            "--left", reference, "--right", port, "--right-name", "php", *sys.argv[1:]
        ]).returncode


if __name__ == "__main__":
    sys.exit(main())
