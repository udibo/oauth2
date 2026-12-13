#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
dotnet publish fuzz -c Release --no-restore -o "$work"
dotnet "$work/Fuzz.dll" --instrument "$work/Udibo.OAuth2.dll"
dotnet "$work/Fuzz.dll" --instrument "$work/Udibo.OAuth2.Identity.dll"
curl -fsSL https://github.com/Metalnem/libfuzzer-dotnet/releases/download/v2025.05.02.0904/libfuzzer-dotnet-debian -o "$work/runner"
echo "efd77b0e4af48cdc75b8acc0c2ce8b8c6bee51521cd5566b4839a7c32832eb4f  $work/runner" | sha256sum -c -
chmod +x "$work/runner"
for target in scope basic-auth jws form redirect-uri dpop phc passkeys; do
  mkdir "$work/$target"
  python3 - "$target" "$work/$target" <<'PY'
import json, pathlib, sys
name, dest = sys.argv[1:]
if name == "passkeys":
    for case in json.loads(pathlib.Path("../conformance/vectors/passkey-authenticator-data.json").read_text())["cases"]:
        pathlib.Path(dest, case["name"]).write_bytes(bytes.fromhex(case["authenticator_data"]))
    sys.exit()
if name == "dpop":
    import base64
    jwk = json.loads(pathlib.Path("../conformance/vectors/jws.json").read_text())["keys"]["es256-a"]
    head = json.dumps({"typ":"dpop+jwt","alg":"ES256","jwk":{key:jwk[key] for key in ("kty","crv","x","y")}}).encode()
    pathlib.Path(dest, "header").write_bytes(base64.urlsafe_b64encode(head).rstrip(b"=") + b".e30.AA")
    sys.exit()
vectors = json.loads(pathlib.Path("../conformance/vectors", ("text" if name == "form" else name) + ".json").read_text())
group, key = ("parse", "header") if name == "basic-auth" else ("cases", "input")
if name == "jws": group, key = "verify", "token"
if name == "form": group, key = "formDecode", "body"
if name == "redirect-uri": group, key = "cases", "redirect_uri"
for i, row in enumerate(vectors[group]):
    pathlib.Path(dest, str(i)).write_bytes(row[key].encode())
PY
  UDIBO_FUZZ_TARGET="$target" "$work/runner" --target_path=dotnet --target_arg="$work/Fuzz.dll" \
    -max_total_time="${1:-5}" -timeout=15 -max_len=4096 "$work/$target"
done
