#!/usr/bin/env bash
set -euo pipefail
probe=$(mktemp src/Udibo.OAuth2/ProbeXXXXXX.cs)
log=$(mktemp)
trap 'unlink "$probe"; unlink "$log"' EXIT
cat > "$probe" <<'CS'
namespace Udibo.OAuth2;
internal static class Probe
{
    internal static void Write(Secret secret, Dictionary<string, object> body)
    {
        body["credential"] = secret;
    }
}
CS
if dotnet build --no-restore src/Udibo.OAuth2 > "$log"; then
  echo 'A secret reached an object-valued dictionary' >&2
  exit 1
fi
grep -F "$(basename "$probe")" "$log" | grep -F 'error UDIBO001:'
