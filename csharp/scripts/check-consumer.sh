#!/usr/bin/env bash
set -euo pipefail
dotnet pack -c Release --no-restore -o artifacts
python3 scripts/package-audit.py
root=$PWD
cp .feed/Udibo.HttpError.*.nupkg artifacts/
cp .packages/bouncycastle.cryptography/*/*.nupkg artifacts/
cp .packages/microsoft.extensions.{logging,dependencyinjection}.abstractions/*/*.nupkg artifacts/
consumer=$(mktemp -d)
mkdir "$consumer/app"
cd "$consumer/app"
export NUGET_PACKAGES="$consumer/packages"
cp "$root/global.json" .
dotnet new web --framework net10.0 --no-restore
for package in Udibo.OAuth2 Udibo.OAuth2.Testing Udibo.OAuth2.Identity Udibo.OAuth2.AspNetCore; do
  dotnet add package "$package" --source "$root/artifacts"
done
sed -n '/^```csharp$/,/^```$/ { /^```/!p; }' "$root/README.md" > Program.cs
dotnet run --no-restore
python3 "$root/scripts/doc-check.py" Program.cs
dotnet run --no-restore -p:TreatWarningsAsErrors=true
dotnet tool install Udibo.OAuth2.Cli --tool-path "$consumer/tools" --source "$root/artifacts"
"$consumer/tools/udibo-oauth2" --version
"$consumer/tools/udibo-oauth2" oidc rotate --help
"$consumer/tools/udibo-oauth2" idp dev --help
python3 "$root/scripts/packaged-examples.py" "$root" "$consumer/examples"
cd "$consumer/examples"
for project in */*.csproj; do
  dotnet restore "$project" --source "$root/artifacts"
  dotnet run --project "$project" -c Release --no-restore -- --smoke
done
