import { config } from "./providers.mjs";
import { bridge } from "./bridge.mjs";
import { CookieJar } from "tough-cookie";
import { once } from "node:events";
import { spawn } from "node:child_process";
const [lang, ...names] = process.argv.slice(2);
const jar = new CookieJar();
for (const n of names) {
  const { issuer, scope } = config(n);
  const cmd = {
    python: "env/bin/python port.py",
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
  const child = spawn(cmd.shift(), [...cmd, n, issuer, scope, process.env.INTEROP_MODE], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const [[code]] = await Promise.all([once(child, "close"), bridge(child, jar)]);
  if (code !== 0) throw Error(lang + " " + n + " failed");
}
