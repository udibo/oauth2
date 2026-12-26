"""Run python3 scripts/provider_metadata.py to check public sign-in metadata.

Use --write to regenerate the snapshot locally, then review the diff against
the presets. A missing declaration is distinct from an explicit false or [].
Never use a URL from a discovery response as a fetch target.
"""

import argparse
import json
import sys
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener

SNAPSHOT = Path(__file__).with_suffix(".json")
DOCUMENTS = {
    "google": "https://accounts.google.com/.well-known/openid-configuration",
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
    if provider == "google":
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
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
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(name, "discovery failed", type(error).__name__, file=sys.stderr)
            continue
        old, new = baseline.get(name, {}), current[name]
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        print(name, " ".join(changed) or "unchanged")
    if len(current) != len(DOCUMENTS):
        return 2
    if write:
        SNAPSHOT.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf8")
        return 0
    return int(current != baseline)


if __name__ == "__main__":
    sys.exit(main())
