"""Check a fixed set of security decisions in isolated PHPUnit processes."""

from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
# Each change must hit exactly one expression, and its named test must fail
# an assertion. A crash, a PHP error or an empty suite never counts.
MUTATIONS = [
    ("secret equality", "Secret", "&& hash_equals(", "&& !hash_equals(", "PhpTest", "testSecretOutput"),
    ("JWT expiry", "Expiry", "$nowSeconds >=", "$nowSeconds >", "CryptoAdapterTest", "testExpiry"),
    ("stored expiry", "Expiry", "milliseconds($now) >=", "milliseconds($now) >", "CryptoAdapterTest", "testExpiry"),
    ("shortest verifier", "Pkce", ">= self::MIN_LENGTH", "> self::MIN_LENGTH", "VectorsTest", "testVector.*pkce.verifiers"),
    ("longest verifier", "Pkce", "<= self::MAX_LENGTH", "< self::MAX_LENGTH", "VectorsTest", "testVector.*pkce.verifiers"),
    ("PKCE comparison", "Pkce", "&& hash_equals(", "&& !hash_equals(", "VectorsTest", "testVector.*pkce"),
]


def run(directory, suite, pattern, source=None):
    report = directory / "results.xml"
    report.unlink(missing_ok=True)
    args = ["php", "vendor/bin/phpunit", "--no-coverage", "--do-not-cache-result",
            "--filter", pattern, "--log-junit", str(report), "tests/" + suite + ".php"]
    if source is not None:
        replacement = directory / "replacement.php"
        replacement.write_text(source)
        bootstrap = directory / "bootstrap.php"
        bootstrap.write_text("<?php require getcwd().'/vendor/autoload.php'; require __DIR__.'/replacement.php';")
        args[2:2] = ["--bootstrap", str(bootstrap)]
    result = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    if result.returncode not in (0, 1) or not report.exists():
        raise RuntimeError(f"PHPUnit could not run {suite} ({result.returncode})")
    cases = ET.parse(report).findall(".//testcase")
    if not cases or any(c.find("error") is not None or c.find("skipped") is not None for c in cases):
        raise RuntimeError(f"Invalid test result for {suite}")
    failures = [c for c in cases if c.find("failure") is not None]
    if result.returncode != int(bool(failures)):
        raise RuntimeError(f"Unexpected PHPUnit status for {suite}")
    return len(cases), len(failures)


def main():
    with tempfile.TemporaryDirectory(prefix="php-checks-") as tmp:
        directory = Path(tmp)
        baselines = {}
        for name, cls, before, after, suite, pattern in MUTATIONS:
            if (suite, pattern) not in baselines:
                count, failures = run(directory, suite, pattern)
                if failures:
                    sys.exit(f"Original test failed for {name}")
                baselines[suite, pattern] = count
            source = (ROOT / "src" / (cls + ".php")).read_text()
            if source.count(before) != 1:
                sys.exit(f"Update mutation for {name}")
            count, failures = run(directory, suite, pattern, source.replace(before, after))
            if count != baselines[suite, pattern] or failures == 0:
                sys.exit(f"Mutation survived or changed test inventory for {name}")
            print(f"Detected {name}")


if __name__ == "__main__":
    main()
