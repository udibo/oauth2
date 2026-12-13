# C# implementation

Read the repository instructions, ../PORTING.md and PORTING.md. Run from csharp/
with .NET SDK 10.0.405 and Node 24. Run `bash scripts/http-error.sh` before
`dotnet restore --locked-mode` to prepare the temporary pinned feed.
Run `dotnet format --verify-no-changes --no-restore`,
`dotnet test --no-restore -c Release --coverage --coverage-output-format cobertura`,
`node scripts/export-map.ts --check` and `bash scripts/check-consumer.sh`.
Keep the public API files and XML docs current. Every shared behavior goes
through a shared suite. A release needs the owner's switch and a published
HTTP error package. Never set the switch or publish manually.
