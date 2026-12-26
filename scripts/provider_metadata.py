"""Run python3 scripts/provider_metadata.py to check public sign-in metadata.

Use --write to regenerate the snapshot locally, then review the diff against
the presets. A missing declaration is distinct from an explicit false or [].
Never use a URL from a discovery response as a fetch target.
"""

import argparse
import json
from http.client import HTTPException
import sys
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener

SNAPSHOT = Path(__file__).with_suffix(".json")
DOCUMENTS = {
    "google": "https://accounts.google.com/.well-known/openid-configuration",
    "google-oauth": "https://accounts.google.com/.well-known/oauth-authorization-server",
    "apple": "https://appleid.apple.com/.well-known/openid-configuration",
    "microsoft-common": "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
    "microsoft-organizations": "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration",
    "discord": "https://discord.com/.well-known/oauth-authorization-server",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def select(provider, document):
    fields = ["issuer", "authorization_endpoint", "token_endpoint"]
    if provider != "discord":
        fields.append("jwks_uri")
    if provider in ("google", "google-oauth"):
        fields.append("userinfo_endpoint")
    result = {}
    for key in fields:
        value = document[key]
        if not isinstance(value, str) or not value.startswith("https://"):
            raise ValueError(key)
        result[key] = value
    for key in ("code_challenge_methods_supported", "token_endpoint_auth_methods_supported"):
        if key in document:
            methods = document[key]
            if not isinstance(methods, list) or not all(isinstance(m, str) for m in methods):
                raise ValueError(key)
            result[key] = sorted(set(methods))
    flag = "authorization_response_iss_parameter_supported"
    if flag in document:
        if not isinstance(document[flag], bool):
            raise ValueError(flag)
        result[flag] = document[flag]
    return result


def alerts(changes, failures, previous):
    return {**changes, **{name: ["unreachable"] for name in sorted(failures & previous)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    write = args.write
    changes, failures = {}, set()
    baseline = {} if write else json.loads(SNAPSHOT.read_text(encoding="utf8"))
    current = {}
    opener = build_opener(NoRedirect)
    opener.addheaders = [("User-Agent", "udibo-oauth2/1.0 (+https://github.com/udibo/oauth2)")]
    for name, url in DOCUMENTS.items():
        try:
            with opener.open(url, timeout=15) as response:
                raw = response.read(262145)
            if len(raw) > 262144:
                raise ValueError("oversized")
            current[name] = select(name, json.loads(raw))
        except (OSError, HTTPException) as error:
            failures.add(name)
            print(name, "unreachable", type(error).__name__, file=sys.stderr)
            continue
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            changes[name] = ["invalid_metadata"]
            print(name, "discovery failed", type(error).__name__, file=sys.stderr)
            continue
        old, new = baseline.get(name, {}), current[name]
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        if changed:
            changes[name] = changed
        print(name, " ".join(changed) or "unchanged")
    if args.report:
        previous = set()
        if args.previous and args.previous.is_file():
            previous = set(json.loads(args.previous.read_text())["failures"])
        report = {"failures": sorted(failures), "alerts": alerts(changes, failures, previous)}
        args.report.write_text(json.dumps(report) + "\n")
        return 0
    if len(current) != len(DOCUMENTS):
        return 2
    if write:
        SNAPSHOT.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf8")
        return 0
    return int(current != baseline)


if __name__ == "__main__":
    sys.exit(main())
