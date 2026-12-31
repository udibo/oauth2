"""Run documented consumer examples in a disposable project using registry builds."""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import tomllib
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener, urlopen
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
README = "README.md"
QUICK = "docs/quickstart.md"
API = "docs/guides/protect-an-api.md"
LOGIN = "docs/guides/add-sign-in.md"
FENCES = re.compile(r"^```([^\n]*)\n(.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)


class DownloadError(RuntimeError):
    """A package manager could not retrieve a dependency."""


DOWNLOAD = re.compile(
    r"(?:failed|unable) to (?:download|fetch|retrieve|load the service index)|"
    r"could not (?:GET |download|fetch|resolve all files)|download failed|"
    r"(?:registry|packages?|dependencies) (?:unavailable|could not be downloaded)|"
    r"(?:npm (?:ERR!|error) (?:code )?)(?:E404|ETARGET|ECONN|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|E5\d\d)|"
    r"go: [^\n]+@latest: no matching versions for query |"
    r"go: [^\n]+: invalid version: unknown revision |"
    r"NU1301|no matching distribution found|Gem::RemoteFetcher|"
    r"https?://(?:proxy\.golang\.org|registry\.npmjs\.org|repo\.maven\.apache\.org|"
    r"pypi\.org|files\.pythonhosted\.org|api\.nuget\.org|repo\.packagist\.org|"
    r"rubygems\.org|(?:index|static)\.crates\.io)/[^\n]*(?:[45]\d\d |timeout|no such host|connection reset|connection refused)|"
    r"network failure seems to have happened|could not find gem|could not find a version that satisfies",
    re.IGNORECASE,
)


def sample_from_error(label, logs):
    """Identify a failed example in a combined compiler or test invocation."""
    patterns = (
        r"guides/([a-z0-9-]+-\d+\.[jt]sx?)\(",
        r"src/test/java/([a-z0-9_]+/\w+\.java):",
        r"([a-z0-9-]+\.md-\d+)\(",
        r"--- FAIL: (Example\w+)",
        r"test (?:src/lib.rs - )?([a-zA-Z0-9_:]+ \(line \d+\)) \.\.\. FAILED",
    )
    for pattern in patterns:
        match = re.search(pattern, logs)
        if match:
            return match[1]
    if label.startswith("C# guide checks"):
        blocks = re.findall(r"^([a-z0-9-]+\.md block \d+)$", logs, re.MULTILINE)
        if blocks:
            return blocks[-1]
    return label


class Consumer:
    def __init__(self, language, directory):
        self.docs = ROOT / language
        self.cwd = directory
        self.sample = "package install"
        self.version = "latest (unresolved)"
        self.env = dict(os.environ)
        for name in (
            "PYTHONPATH",
            "NODE_PATH",
            "BUNDLE_GEMFILE",
            "RUBYOPT",
            "COMPOSER",
        ):
            self.env.pop(name, None)
        for name in (
            "AUTH_ISSUER",
            "AUTH_CLIENT_ID",
            "AUTH_CLIENT_SECRET",
            "AUTH_CALLBACK_URL",
            "PORT",
            "RUN_BROWSER",
            "IDP_SIGNING_KEY",
        ):
            self.env.pop(name, None)
        self.env["GOWORK"] = "off"

    def blocks(self, page, language):
        self.sample = str(page)
        return [
            code
            for kind, code in FENCES.findall((self.docs / page).read_text())
            if re.split(r"[ ,]", kind)[0] == language
        ]

    def block(self, page, language, contains=""):
        matches = [body for body in self.blocks(page, language) if contains in body]
        self.sample = f"{page} [{language} {contains}]"
        if len(matches) != 1:
            raise ValueError(f"expected one matching block, found {len(matches)}")
        return matches[0]

    def save(self, name, body):
        path = self.cwd / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(body)
        self.sample = self.sample.split(" → ")[0] + f" → {name}"

    def run(self, *args, expect=""):
        print(self.sample, *args, flush=True)
        result = subprocess.run(
            args,
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=1200,
            check=False,
        )
        if result.returncode or expect not in result.stdout:
            error = RuntimeError
            logs = result.stdout + "\n" + result.stderr
            self.sample = sample_from_error(self.sample, logs)
            if result.returncode and DOWNLOAD.search(logs):
                error = DownloadError
            raise error(
                f"{args} exited {result.returncode}, expected {expect!r}\n"
                + result.stdout[-4000:]
                + result.stderr[-4000:]
            )
        if expect:
            print("verified", expect)
        return result.stdout


def python(c):
    c.run(sys.executable, "-m", "venv", "env")
    py = str(
        c.cwd / ("env/Scripts/python.exe" if os.name == "nt" else "env/bin/python")
    )
    c.run(
        py,
        "-m",
        "pip",
        "install",
        "udibo-oauth2[fastapi,django,flask,testing,identity]",
        "httpx",
        "djangorestframework",
        "requests",
    )
    c.version = c.run(
        py, "-c", "import importlib.metadata as m; print(m.version('udibo-oauth2'))"
    ).strip()
    print(c.version)
    accounts = c.blocks("docs/guides/add-login.md", "python")[0]
    c.env["INTROSPECTION_SECRET"] = "example-secret"
    for path in [
        c.docs / README,
        c.docs / QUICK,
        *sorted((c.docs / "docs/guides").glob("*.md")),
    ]:
        page = str(path.relative_to(c.docs))
        count = 0
        for kind, body in FENCES.findall(path.read_text()):
            if not kind.startswith("python"):
                continue
            count += 1
            c.sample = f"{page} Python block {count}"
            if (path.stem, count) in {("add-login", 3), ("migrate-passwords", 1)}:
                body = accounts + "\n" + body
            c.save("sample.py", body)
            if kind == "python" or page == README:
                c.run(py, "sample.py")
            else:
                c.run(py, "-m", "py_compile", "sample.py")
        if page in (README, QUICK) and not count:
            raise ValueError(f"{page} has no Python samples")

    if "app.include_router(router)" not in (c.docs / API).read_text():
        raise ValueError(f"{API} must register the items router")
    app = c.blocks(API, "python")
    c.save("app.py", app[0] + "\n" + app[2] + "\napp.include_router(router)\n")
    c.run(py, "-c", "from app import app; assert '/items' in app.openapi()['paths']")


def php(c):
    with urlopen(
        "https://repo.packagist.org/p2/udibo/oauth2.json", timeout=30
    ) as response:
        releases = json.load(response)["packages"]["udibo/oauth2"]
    latest = next(
        item["version"].removeprefix("v")
        for item in releases
        if re.fullmatch(r"v?\d+\.\d+\.\d+", item["version"])
    )
    c.version = latest
    series = latest.rsplit(".", 1)[0]
    for page in (README, QUICK):
        c.sample = f"{page} Composer install"
        if (
            f"composer require udibo/oauth2:^{series} nyholm/psr7:^1.8`"
            not in (c.docs / page).read_text()
        ):
            raise ValueError(f"expected a Composer example for udibo/oauth2:^{series}")
    c.run(
        "composer",
        "require",
        "--no-interaction",
        f"udibo/oauth2:^{series}",
        "nyholm/psr7:^1.8",
        "symfony/cache:^8.1",
    )
    versions = json.loads(c.run("composer", "show", "udibo/oauth2", "--format=json"))[
        "versions"
    ]
    print(versions)
    if latest not in [v.removeprefix("v") for v in versions]:
        raise ValueError(f"expected udibo/oauth2 {latest}, got {versions}")
    for page, expected in [
        (README, ["https://issuer.example/oauth2/token", "", ""]),
        (QUICK, ["Read allowed, write refused"]),
        (API, ["403 200 401", "401 200 401 403 204", ""]),
        (
            LOGIN,
            [
                '"issuer": "http://127.0.0.1:9000"',
                None,
                "S256 exchange complete",
                "Profile matched",
            ],
        ),
    ]:
        for i, (body, result) in enumerate(
            zip(c.blocks(page, "php"), expected, strict=True)
        ):
            if result is None:
                continue
            c.sample = f"{page} PHP block {i + 1}"
            c.save("sample.php", body)
            c.run(
                "php",
                "-d",
                "zend.assertions=1",
                "-d",
                "assert.exception=1",
                "sample.php",
                expect=result,
            )

    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        if page.stem in ("protect-an-api", "add-sign-in"):
            continue
        if page.stem in ("laravel", "symfony"):
            required = [f"udibo/oauth2-{page.stem}:^{series}"]
            if page.stem == "laravel":
                required.append("illuminate/events:^13.0")
            c.sample = page.name
            c.run("composer", "require", "--no-interaction", *required)
        blocks = c.blocks(page.relative_to(c.docs), "php")
        if page.stem == "use-udibo":
            blocks = [blocks[0] + blocks[1].removeprefix("<?php")]
        for number, code in enumerate(blocks, 1):
            c.sample = f"{page.name} PHP block {number}"
            c.save("sample.php", code)
            c.run(
                "php",
                "-d",
                "zend.assertions=1",
                "-d",
                "assert.exception=1",
                "sample.php",
            )

    browser = c.block(LOGIN, "php", "new BffProxy(")
    c.run(
        "composer",
        "require",
        "--no-interaction",
        f"udibo/oauth2-laravel:^{series}",
        "illuminate/events:^13.0",
        "guzzlehttp/guzzle",
    )
    c.save("sample.php", browser)
    c.run("php", "-d", "zend.assertions=1", "-d", "assert.exception=1", "sample.php")


def ruby(c):
    c.run("bundle", "init")
    with urlopen(
        "https://rubygems.org/api/v1/gems/udibo-oauth2.json", timeout=30
    ) as response:
        latest = json.load(response)["version"]
    c.version = latest
    c.run("bundle", "add", "udibo-oauth2-testing", "--version", "=" + latest)
    print(c.run("bundle", "info", "udibo-oauth2", expect=f"udibo-oauth2 ({latest})"))
    for page, marker, expected in [
        (README, "", "https://issuer.example/jwks"),
        (QUICK, "", "401 403 200 reader"),
        (LOGIN, "S256 exchange complete", "S256 exchange complete"),
    ]:
        c.save("sample.rb", c.block(page, "ruby", marker))
        c.run("bundle", "exec", "ruby", "sample.rb", expect=expected)

    c.sample = "Ruby framework dependencies"
    with (c.cwd / "Gemfile").open("a") as gems:
        for gem in ("udibo-oauth2-rails", "udibo-oauth2-identity"):
            gems.write(f'\ngem "{gem}", "= {latest}"\n')
        for gem in (
            "sqlite3",
            "bcrypt",
            "puma",
        ):
            gems.write(f'\ngem "{gem}"\n')
        for gem in ("actionpack", "railties", "activerecord"):
            gems.write(f'gem "{gem}", "~> 8.1.0"\n')
        gems.write('gem "sinatra", "4.2.2"\n')
    c.run("bundle", "install")
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        blocks = c.blocks(page.relative_to(c.docs), "ruby")
        if page.stem in ("add-mfa", "add-passkeys", "passwordless", "use-udibo"):
            blocks = ["\n".join(blocks)]
        if page.stem == "protect-an-api":
            blocks[3:5] = [blocks[3] + blocks[4]]
        if page.stem == "host-an-authorization-server":
            blocks[:2] = [blocks[0] + blocks[1]]
        for number, code in enumerate(blocks, 1):
            c.sample = f"{page.name} Ruby example {number}"
            c.save("sample.rb", code)
            c.run("bundle", "exec", "ruby", "sample.rb")


GO_MODULE = "github.com/udibo/oauth2/go"


def go_introduction(source, declaration):
    """Best effort only. A shallow checkout can misattribute every declaration."""
    try:

        def git(*args):
            return subprocess.check_output(
                ["git", *args], cwd=source.parent, stderr=subprocess.DEVNULL, text=True
            ).strip()

        if git("rev-parse", "--is-shallow-repository") == "false":
            subject = git(
                "log", "-1", "--format=%s", "-G", declaration, "--", source.name
            )
            if pr := re.search(r"\(#(\d+)\)$", subject):
                return f" (PR {pr[1]})"
    except (OSError, subprocess.CalledProcessError):
        pass
    return ""


def go_diagnostic(c, sources, logs):
    """Only call a missing symbol unreleased if the imported package declares it."""
    failure = re.search(r"--- FAIL: (\w+)", logs)
    for source, page in sources.items():
        code = source.read_text()
        error = re.search(rf"(?m)^(?:\./)?{re.escape(source.name)}:\d+:\d+: (.*)", logs)
        if not error and not (failure and f"func {failure[1]}(" in code):
            continue
        c.sample = f"{page} ({source.relative_to(c.docs)})"
        if not error:
            c.sample += f" {failure[1]}"
            return
        missing = re.match(r"undefined: (\w+)\.([A-Z]\w*)", error[1])
        if not missing:
            return
        alias, symbol = missing.groups()
        for local, path in re.findall(
            rf'(?m)(?:^|[;(])\s*(?:import\s+)?(?:(\w+)\s+)?"{re.escape(GO_MODULE)}((?:/[\w.-]+)*)"',
            code,
        ):
            directory = c.docs / path.lstrip("/")
            if (
                ".." in directory.parts
                or (local or (directory.name if path else "oauth2")) != alias
            ):
                continue
            declaration = rf"^(func|type|const|var) {symbol}([^a-zA-Z0-9_]|$)"
            for file in directory.glob("*.go"):
                if not file.name.endswith("_test.go") and re.search(
                    declaration, file.read_text(), re.MULTILINE
                ):
                    c.sample += f" - guide is ahead of the package: {alias}.{symbol}"
                    c.sample += go_introduction(file, declaration)
                    return
        return


def go_guides(c):
    # Declarations in one package share helpers (for example the account store).
    # Copy only guide sources. Go's docs tests check the fences against these files.
    groups = {}
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        for name in re.findall(r"<!-- example: ([^\n]+?\.go)/", page.read_text()):
            source = c.docs / name
            if not source.resolve().is_relative_to(c.docs.resolve()):
                raise ValueError(f"invalid example path: {name}")
            groups.setdefault(source.parent, {}).setdefault(source, page.name)
    if not groups:
        raise ValueError("no Go guide examples found")

    base = c.cwd
    dependencies = {
        "gin": "github.com/gin-gonic/gin@v1.12.0",
        "echo": "github.com/labstack/echo/v5@v5.5.0",
    }
    for i, (directory, sources) in enumerate(groups.items()):
        c.cwd = base / f"examples-{i}"
        c.cwd.mkdir()
        c.sample = str(directory.relative_to(c.docs))
        c.run("go", "mod", "init", "example.com/guides")
        c.run("go", "mod", "edit", f"-require={GO_MODULE}@{c.version}")
        if directory.name in dependencies:
            c.run("go", "get", dependencies[directory.name])
        for source, page in sources.items():
            c.sample = f"{page} ({source.relative_to(c.docs)})"
            (c.cwd / source.name).write_bytes(source.read_bytes())
        c.sample = str(directory.relative_to(c.docs))
        try:
            output = c.run(
                "go", "test", "-mod=mod", "-count=1", "-v", ".", expect="PASS:"
            )
        except RuntimeError as error:
            go_diagnostic(c, sources, str(error))
            raise
        for line in output.splitlines():
            if line.startswith("--- PASS:"):
                print(line)
        selected = c.run("go", "list", "-m", "-f", "{{.Version}}", GO_MODULE).strip()
        if selected != c.version:
            raise ValueError(f"expected {GO_MODULE} {c.version}, got {selected}")


def go(c):
    module = GO_MODULE
    c.run("go", "mod", "init", "example.com/issuer")
    c.run("go", "get", module + "/oauthtest@latest")
    c.version = c.run("go", "list", "-m", "-f", "{{.Version}}", module).strip()
    print(module, c.version)
    body = c.block(README, "go", "Example_discovery")
    if "package " not in body:
        body = (
            'package issuer_test\nimport ("context";"encoding/json";"fmt";"time";'
            f'"{module}/oauthtest")\n'
        ) + body
    c.save("issuer_test.go", body)
    c.run("go", "test", "-count=1", ".")
    commands = c.block(QUICK, "sh", "go mod init")
    c.cwd = c.cwd / "quickstart"
    c.cwd.mkdir()
    # Only execute the three consumer commands, never an arbitrary shell fence.
    steps = [shlex.split(line) for line in commands.splitlines() if line.strip()]
    expected = [
        ["go", "mod", "init", "example.com/quickstart"],
        ["go", "get", module + "@latest"],
        [
            "go",
            "test",
            "-mod=mod",
            "-run",
            "^Example_verifyJWTAccessTokens$",
            "-v",
            module + "/docs",
        ],
    ]
    if steps != expected:
        raise ValueError("unexpected module setup or example filter")
    for step in steps[:2]:
        c.run(*step)
    c.run(*steps[2], expect="PASS: Example_verifyJWTAccessTokens")
    go_guides(c)


def java(c):
    url = (
        "https://repo.maven.apache.org/maven2/com/udibo/udibo-oauth2/maven-metadata.xml"
    )
    with urlopen(url, timeout=30) as response:
        latest = ElementTree.parse(response).findtext("versioning/release")
    if not latest:
        raise ValueError("no Maven Central release")
    c.version = latest
    print("com.udibo:udibo-oauth2", latest)
    base = c.cwd
    for page, name, task, folder in [
        (README, "IssuerCheck", "checkIssuer", "test"),
        (API, "ApiCheck", "run", "main"),
        (LOGIN, "SignInCheck", "checkSignIn", "test"),
    ]:
        c.cwd = base / name
        build = c.block(
            page,
            "kotlin",
            '  implementation("com.udibo:udibo-oauth2-servlet")\n  testImplementation'
            if page == README
            else "udibo-oauth2-bom",
        )
        if page == README:
            build = (
                "plugins { java }\nrepositories { mavenCentral() }\n"
                + build
                + c.block(page, "kotlin", "checkIssuer")
            )
            c.save(
                "src/main/java/ProtectedApi.java",
                c.block(README, "java", "class ProtectedApi"),
            )
        if "udibo-oauth2-bom:" + latest + '"' not in build:
            raise ValueError(f"stale BOM, expected {latest}")
        c.save("build.gradle.kts", build)
        c.save(f"src/{folder}/java/{name}.java", c.block(page, "java", "class " + name))
        expected = {README: "200 404", API: "302 403", LOGIN: "S256 exchange complete"}
        c.run("gradle", task, expect=expected[page])

    c.cwd = base / "Guides"
    c.save("build.gradle.kts", c.block(README, "kotlin", "org.junit.jupiter"))
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        for number, code in enumerate(c.blocks(page.relative_to(c.docs), "java")):
            kind = re.search(
                r"^(?:public )?(?:(?:abstract|final) )?(?:class|interface|record) (\w+)",
                code,
                re.MULTILINE,
            )
            if not kind:
                raise ValueError(f"missing type in {page.name} block {number + 1}")
            package = page.stem.replace("-", "_") + str(number)
            c.save(
                f"src/test/java/{package}/{kind[1]}.java",
                f"package {package};\n" + code,
            )
    c.sample = "guide classes (directory names identify guide and zero-based block)"
    c.run("gradle", "testClasses")


def check_nuget(project, latest):
    assets = json.loads((project / "obj/project.assets.json").read_text())
    resolved = [key for key in assets["libraries"] if key.startswith("Udibo.OAuth2/")]
    if resolved != [f"Udibo.OAuth2/{latest}"]:
        raise ValueError(f"expected Udibo.OAuth2/{latest}, got {resolved}")


def csharp(c):
    base = c.cwd
    # NuGet can reuse a cached version list even in an empty project.
    c.env["NUGET_HTTP_CACHE_PATH"] = str(base / "http-cache")
    url = "https://api.nuget.org/v3-flatcontainer/udibo.oauth2/index.json"
    with urlopen(url, timeout=30) as response:
        versions = json.load(response)["versions"]
    latest = next(v for v in reversed(versions) if re.fullmatch(r"\d+\.\d+\.\d+", v))
    c.version = latest
    print("Udibo.OAuth2", latest)
    c.cwd = base / "Quick"
    c.save("Check.csproj", c.block(QUICK, "xml"))
    c.save("Program.cs", c.block(QUICK, "csharp", "var provider ="))
    c.run("dotnet", "run", expect="200 401")
    check_nuget(c.cwd, latest)
    for page, name in [
        (README, "IssuerCheck"),
        (API, "ApiCheck"),
        (LOGIN, "SignInCheck"),
    ]:
        c.cwd = base
        setup = c.block(page, "sh", f"dotnet new web -n {name} ")
        c.run("dotnet", "new", "web", "-n", name, "--framework", "net10.0")
        c.cwd = base / name
        for package in re.findall(r"^dotnet add package ([\w.]+)", setup, re.MULTILINE):
            c.run("dotnet", "add", "package", package)
        if page == README:
            print(c.run("dotnet", "list", "package", "--include-transitive"))
            source = "".join(c.blocks(README, "csharp")) + c.block(
                QUICK, "csharp", "var granted"
            )
            expected = "https://issuer.example/jwks"
        else:
            expected = "401 401 403 200" if page == API else "S256 exchange complete"
            source = c.block(
                page,
                "csharp",
                "S256 exchange complete"
                if page == LOGIN
                else "using Udibo.OAuth2.Testing;",
            )
            if page == LOGIN:
                source = "using Udibo.OAuth2;\nusing Udibo.OAuth2.Testing;\n" + source
        c.save("Program.cs", source)
        c.run("dotnet", "run", "--no-launch-profile", expect=expected)
        check_nuget(c.cwd, latest)

    c.cwd = base
    setup = c.block(LOGIN, "sh", "dotnet new web -o Browser")
    c.run("dotnet", "new", "web", "-o", "Browser", "--framework", "net10.0")
    c.cwd = base / "Browser"
    for package in re.findall(r"^dotnet add package ([\w.]+)", setup, re.MULTILINE):
        c.run("dotnet", "add", "package", package)
    c.save("Program.cs", c.block(LOGIN, "csharp", "MapUdiboOAuth2Bff"))
    c.run("dotnet", "run", "--no-launch-profile")
    check_nuget(c.cwd, latest)

    # Each project uses the packages above. Combine independent statements in
    # separate functions so one restore and build covers the other guide blocks.
    c.cwd = base / "Quick"
    calls = []
    methods = []
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        if page.stem in ("protect-an-api", "add-sign-in"):
            continue
        blocks = c.blocks(page.relative_to(c.docs), "csharp")
        if page.stem == "host-an-authorization-server":
            # The Kestrel example uses the ASP.NET Core references from ApiCheck.
            c.cwd = base / "ApiCheck"
            c.save(
                "Program.cs",
                "using Udibo.OAuth2;\nusing Udibo.OAuth2.AspNetCore;\n"
                "using Udibo.OAuth2.Testing;\n" + blocks[0],
            )
            c.run("dotnet", "run", "--no-launch-profile", expect="200 405")
            c.cwd = base / "Quick"
            blocks = [blocks[1] + blocks[2]]
        for number, body in enumerate(blocks, 1):
            name = f"Example{len(calls)}"
            calls.append(
                f'Console.WriteLine("{page.name} block {number}"); await {name}();'
            )
            methods.append(
                f"static async Task {name}() {{\nawait Task.CompletedTask;\n"
                f'#line 1 "{page.name}-{number}"\n{body}\n#line default\n}}'
            )
    c.sample = "C# guide checks"
    # This is the example user store linked directly from the login guide.
    c.save("GuideAccounts.cs", (c.docs / "examples/GuideAccounts.cs").read_text())
    c.save("Program.cs", "\n".join(calls + methods))
    c.run("dotnet", "run", "--no-restore")


def check_rust_version(c, latest):
    tree = c.run("cargo", "tree", "--depth", "1", "--prefix", "none")
    if f"udibo-oauth2 v{latest}" not in tree.splitlines():
        raise ValueError(f"expected udibo-oauth2 v{latest}, got\n{tree}")


def rust(c):
    base = c.cwd
    c.run("cargo", "init", "--bin", "--vcs", "none", "--name", "latest")
    c.run("cargo", "add", "udibo-oauth2")
    latest = tomllib.loads((base / "Cargo.toml").read_text())["dependencies"][
        "udibo-oauth2"
    ]
    c.version = latest
    print("udibo-oauth2", latest)
    c.env["CARGO_TARGET_DIR"] = str(base / "target")
    c.cwd = base / "routes"
    c.save("Cargo.toml", c.block(QUICK, "toml", 'name = "issuer-check"'))
    c.save("src/main.rs", c.block("docs/guides/axum.md", "rust", "AuthorizationRoutes"))
    c.run("cargo", "run", expect="returned 405 Method Not Allowed")
    check_rust_version(c, latest)
    for page, name, marker, expected in [
        (README, "issuer-check", "Verified issuer", "Verified issuer"),
        (API, "api-trust", "struct MapClaims", "false\nfalse\ntrue"),
        (LOGIN, "check-pkce", "S256 exchange complete", "S256 exchange complete"),
    ]:
        c.cwd = base / name
        c.sample = page
        manifest = c.block(
            page,
            "toml",
            'features = ["client"]' if page == LOGIN else 'features = ["tenant"]',
        )
        c.save(
            "Cargo.toml",
            f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2024"\n'
            + ("" if "[dependencies]" in manifest else "[dependencies]\n")
            + manifest,
        )
        c.save("src/main.rs", c.block(page, "rust", marker))
        c.run("cargo", "run", expect=expected)
        check_rust_version(c, latest)

    c.cwd = base / "guides"
    c.save("Cargo.toml", c.block(QUICK, "toml", "[dev-dependencies]"))
    modules = []
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        module = page.stem.replace("-", "_")
        c.save(page.name, page.read_text())
        modules.append(f'#[doc = include_str!("../{page.name}")] pub mod {module} {{}}')
    c.save("src/lib.rs", "\n".join(modules))
    c.sample = "Rust guide doctests"
    c.run("cargo", "test", "--doc")


def typescript(c):
    c.run("npm", "init", "-y")
    c.run("npm", "pkg", "set", "type=module")
    latest = c.run(
        "npm", "view", "@udibo/oauth2", "dist-tags.latest", "--prefer-online"
    ).strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", latest):
        raise ValueError(f"unexpected latest npm version {latest!r}")
    c.version = latest
    c.run("npm", "install", f"@udibo/oauth2@{latest}", "hono", "@hono/node-server")
    print(c.run("npm", "ls", "@udibo/oauth2", expect=f"@udibo/oauth2@{latest}"))
    for page, file, kind, marker, expected in [
        (README, "issuer.mts", "ts", "token_type", "200 Bearer"),
        (README, "api.mts", "ts", "HonoResourceServer", ""),
        (QUICK, "worker.mjs", "js", "denied.status", "403 200"),
    ]:
        c.save(file, c.block(page, kind, marker))
        c.run("node", file, expect=expected)
    c.save("idp.json", c.block(QUICK, "json"))
    c.save("app.js", c.block(QUICK, "js", "HonoBff"))
    opener = build_opener(ProxyHandler({}))
    with ExitStack() as stack:
        for args, url, marker in [
            (
                [
                    "node_modules/.bin/udibo-oauth2",
                    "idp",
                    "dev",
                    "--config",
                    "idp.json",
                ],
                "http://127.0.0.1:9000/.well-known/openid-configuration",
                "issuer",
            ),
            (["node", "app.js"], "http://127.0.0.1:3100/", "Sign in"),
        ]:
            proc = subprocess.Popen(
                args, cwd=c.cwd, env=c.env, stdout=subprocess.DEVNULL
            )
            stack.enter_context(proc)
            stack.callback(proc.terminate)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(f"{args[0]} stopped before serving {url}")
                try:
                    with opener.open(url, timeout=2) as response:
                        if marker in response.read().decode():
                            break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError(f"missing {marker} at {url}")

    c.sample = "TypeScript guide dependencies"
    c.run(
        "npm",
        "install",
        "--ignore-scripts",
        "typescript",
        "@types/node",
        "@angular/core",
        "@playwright/test",
        "@node-rs/argon2",
        "bcryptjs",
        "@nestjs/common",
        "@nestjs/core",
        "express",
        "express-session",
        "fastify",
        "jsdom",
        "passport",
        "passport-oauth2",
        "react",
        "react-dom",
        "supertest",
        "vitest",
        "vue",
        "@simplewebauthn/browser",
        "@types/express",
        "@types/express-session",
        "@types/jsdom",
        "@types/passport",
        "@types/passport-oauth2",
        "@types/react",
        "@types/react-dom",
        "@types/supertest",
    )
    for page in sorted((c.docs / "docs/guides").glob("*.md")):
        for number, (kind, code) in enumerate(FENCES.findall(page.read_text()), 1):
            if kind == "ts ignore" and page.stem in (
                "run-a-local-identity-provider",
                "migrate-passwords",
            ):
                kind = "ts"
                if "strictPhc(" in code:
                    code = (
                        c.block(page.relative_to(c.docs), "ts", "function strictPhc")
                        + "\n"
                        + code
                    )
            if kind in ("ts", "tsx", "js"):
                c.save(f"guides/{page.stem}-{number}.{kind}", code)
    options = {
        "target": "ES2022",
        "lib": ["ESNext", "DOM", "DOM.Iterable"],
        "types": ["node"],
        "module": "NodeNext",
        "jsx": "react-jsx",
        "strict": True,
        "skipLibCheck": True,
        "allowJs": True,
        "checkJs": True,
        "noEmit": True,
        "allowImportingTsExtensions": True,
    }
    c.save(
        "tsconfig.json",
        json.dumps({"compilerOptions": options, "include": ["guides/*"]}),
    )
    c.sample = "guide type check (file names include fence numbers)"
    c.run("node_modules/.bin/tsc", "--pretty", "false")


CHECKS = {
    fn.__name__: fn for fn in (typescript, python, go, java, csharp, php, ruby, rust)
}


def check(language, report=None):
    for attempt in range(2):
        with TemporaryDirectory(prefix="oauth-consumer-") as tmp:
            folder = Path(tmp).resolve()
            if folder.is_relative_to(ROOT):
                raise SystemExit("Set TMPDIR outside the checkout")
            consumer = Consumer(language, folder)
            try:
                CHECKS[language](consumer)
            except Exception as error:
                if attempt == 0 and isinstance(
                    error, (DownloadError, URLError, TimeoutError)
                ):
                    print(f"Retrying {language} after a download failure", flush=True)
                    time.sleep(10)
                    continue
                if report:
                    report.write_text(
                        json.dumps(
                            {"sample": consumer.sample, "version": consumer.version}
                        )
                    )
                raise SystemExit(
                    f"FAIL {language} {consumer.version} {consumer.sample}: {error}"
                ) from error
            print("PASS", language, consumer.version)
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("language", choices=CHECKS)
    parser.add_argument("--failure-report", type=Path)
    args = parser.parse_args()
    check(args.language, args.failure_report)


if __name__ == "__main__":
    main()
