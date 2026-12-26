import { spawn } from "node:child_process";
const [lang, ...names] = process.argv.slice(2);
for (const n of names) {
  const issuer =
    "http://127.0.0.1:" + { kc: "9101/realms/lab", op: "9102", dex: "9103", hydra: "4444/" }[n];
  const cmd = {
    ruby: "bash tool.sh ruby:3.4-slim env SSL_CERT_FILE=/lab/lab.crt GEM_PATH=/lab/gems ruby test.rb",
    php: "bash tool.sh composer:2 php -d zend.assertions=1 -d assert.exception=1 test.php",
    java:
      lang === "java"
        ? "java -ea -cp .:" + (await import("node:fs")).readFileSync("cp", "utf8").trim() + " Lab"
        : "",
    go: "ports/go/lab",
    rust: "ports/rs/target/debug/lab",
    cs: "bash tool.sh mcr.microsoft.com/dotnet/sdk:10.0 dotnet cs/bin/Debug/net10.0/cs.dll",
  }[lang].split(" ");
  console.error(lang, n);
  const child = spawn(cmd.shift(), [...cmd, n, issuer], { stdio: ["pipe", "pipe", "inherit"] });
  const bridge = spawn("node", ["bridge.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
  child.stdout.pipe(bridge.stdin);
  bridge.stdout.pipe(child.stdin);
  const statuses = await Promise.all(
    [child, bridge].map(
      (p) =>
        new Promise((resolve, reject) => {
          p.on("error", reject);
          p.on("close", resolve);
        }),
    ),
  );
  if (statuses.some((s) => s !== 0)) throw Error(lang + " " + n + " failed");
}
