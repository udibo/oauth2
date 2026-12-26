# Test examples against public releases

Run one command from the repository root. You need Python 3.11 or newer,
a Linux or macOS shell, and the tools in the corresponding row. Run only
on a trusted checkout. The check executes code from the documentation
and installs dependencies from the public registries.

| Command | Tools |
| --- | --- |
| `python3 scripts/published.py typescript` | Node 22.18+ and npm. Ports 3100 and 9000 must be free. |
| `python3 scripts/published.py python` | Python with venv and pip |
| `python3 scripts/published.py go` | Go 1.26+, cgo and a C compiler |
| `python3 scripts/published.py java` | JDK 21+ and Gradle 9 |
| `python3 scripts/published.py csharp` | .NET 10 SDK |
| `python3 scripts/published.py php` | PHP 8.4, Composer 2, SQLite, mbstring and XML extensions |
| `python3 scripts/published.py ruby` | Ruby 3.4+, Bundler, SQLite and native gem build tools |
| `python3 scripts/published.py rust` | Current stable Rust, Cargo, CMake, Perl and a C compiler |

The checker creates disposable projects under the system temporary directory.
Set `TMPDIR` outside this checkout. Package managers can reuse their normal
download caches. No library in the checkout is built or installed. The check
uses local fixtures and does not need an account or credentials.

Look for the resolved version and `PASS` followed by the language. A failure
returns a nonzero status with the page, the example or command and the
tool's diagnostic. A stale version can fail even if the sample still builds.
After changing a fence or a linked project, run the relevant command again.

The README and quick-start checks exercise the registry paths, including
the examples those pages link to. Checkout-only applications and hosted
setup steps are excluded. The checker also runs or compiles guide examples.

- TypeScript runs the worker and issuer and checks the local provider and
  Hono app. It type-checks the guide programs including Playwright and password migration. It skips app-specific fragments.
- Python runs the standalone modules and syntax-checks the `no_run` blocks.
  It also checks that the assembled FastAPI app exposes the items routes.
- Go copies the marked example files from this checkout into fresh modules,
  grouping files that share helpers by package. It runs their tests and
  examples against the latest published version, including Gin and Echo.
- Java runs the Gradle consumer projects and compiles guide classes in
  separate packages so repeated class names do not collide.
- C# runs the console and web projects. The login example includes its
  linked sample account store. All OAuth dependencies come from NuGet.
- PHP and Ruby run guide examples with their framework packages. Blocks
  sharing a file run together.
- Rust runs the consumer projects and Cargo documentation tests. Rustdoc
  compiles `no_run` examples and skips `ignore` blocks.

These checks complement each language's source-based tests. A failure on
an unreleased API can mean the example needs to wait for the release.
