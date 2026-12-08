# Porting OAuth2 to Python

The distribution is `udibo-oauth2` and the import name is `udibo.oauth2`, in
the `udibo` [PEP 420](https://peps.python.org/pep-0420/) namespace it shares
with [`udibo.http_error`](https://github.com/udibo/http-error/tree/main/python).
It supports every CPython release that still receives fixes (3.11 and later).
The root [`PORTING.md`](../PORTING.md) holds the conventions every language
follows; this guide records how Python expresses them, and why, and must not
contradict it except through a ledgered divergence (rule 26). The plan and its
progress are in [#692](https://github.com/udibo/oauth2/issues/692).

## Decisions

The owner delegated language-specific technical choices. These were made from
what Python library users expect; the reasons are the ones in #692.

| Python decision | Reason |
| --- | --- |
| Distributions `udibo-oauth2` and `udibo-http-error`; imports `udibo.oauth2` and `udibo.http_error` under one PEP 420 namespace. Users write `from udibo import oauth2` and then `oauth2.Client`. | Rule 22 names the registry package; rule 3 resolves collisions with an application's own `Client` and `User` by the namespace. A namespace package (no `udibo/__init__.py`) lets the two distributions install side by side. |
| Framework support and the testing kit ship as extras (`fastapi`, `django`, `flask`, `identity`, `testing`, `cli`), each added when it lands. The core installs only `cryptography`, `aiohttp`, `ada-url`, `typing-extensions` and `udibo-http-error`. | Rule 22 allows optional features where the registry handles them well; extras are how Python users expect it. |
| Python 3.11 and later; a version is dropped when it reaches end of life. | Every CPython release still receiving fixes. 3.11 brings `StrEnum`, `Self`, `TaskGroup`, `ExceptionGroup` and `tomllib`. |
| **One async API on `asyncio`.** Stores, hooks and policies are `async def`; there is no synchronous copy. | Rule 18 allows one API per package. The contract suites pin concurrent behavior (shared in-flight loads, races, cancellation) that maps onto asyncio tasks. ASGI frameworks (FastAPI, Starlette, Litestar, Quart) and Django's async views call it directly. Two copies, as Authlib has, would double the security surface. Trio is not supported. |
| Sync frameworks reach the core through their adapters, with `asgiref`'s `async_to_sync`. A blocking database driver is wrapped with `asyncio.to_thread` in the application's store. | `async_to_sync` is the bridge Django itself uses. |
| `asyncio.CancelledError` propagates and is never an error response. A shared in-flight load runs in a task a cancelled waiter does not cancel (`asyncio.shield` over an owned task). | Rule 8.3 and rule 18. Awaiting a shared task directly cancels it for every waiter: the trap the Python spike found (`discovery-cache/cancelling-follower-preserves-load`). |
| The core defines small immutable `Request` and `Response` values; a plain ASGI adapter comes first and also runs the conformance harnesses; FastAPI dependencies serve the resource server; Django and Flask adapters follow. | Rule 17: Python has no standard request type. ASGI is the shared standard under the async frameworks. |
| Outbound HTTP goes through an `HttpTransport` protocol the client owns, with a default aiohttp transport that checks the resolved address against the private-address rule, follows no redirects, caps body size and applies the shared timeouts. | Rule 24. aiohttp is asyncio-native, maintained, and its resolver hook lets the transport check the address it actually connects to. An application that prefers httpx supplies its own transport. |
| Crypto from **pyca/cryptography 48 or later** only; JWS, JWK and JWT are a small module of our own enforcing the shared allow-lists; WebAuthn is our own verifier; Argon2 from `argon2-cffi` in the `identity` extra. | One audited backend. Its OpenSSL 3.5 wheels carry ML-DSA. Allow-lists the library controls (rule 23) rather than a general JOSE library's; the same choice Rust made. |
| `py.typed`, strict pyright and strict mypy in CI. Interfaces are `typing.Protocol`s with plain names, never an ABC to inherit. | Rules 1, 2 and 5. |
| `AuthorizationServer[ClientT, UserT]` is generic, with both parameters inferred from the services passed; `typing_extensions` supplies TypeVar defaults on 3.11 and 3.12. | Rule 5's type-checker row: an application names its model types once, and does not write them when they can be inferred. |
| Frozen, slotted dataclasses for models; keyword-only arguments for options; `enum.StrEnum` with an open case for protocol enums; a named sentinel for absent versus `null`; `datetime` in UTC with an injected `Clock`, `time.monotonic` for timeouts. No pydantic dependency. | Rules 10 to 13 and 16. Keeps the core small and the types obvious. |
| `OAuth2Error(HttpError)` carries the code as data. Calling `OAuth2Error(code=...)` with a built-in code returns that code's subclass (`OAuth2Error(code="invalid_grant")` is an `InvalidGrantError`), and an unknown code stays a plain `OAuth2Error` with status 500, so `isinstance` and `.code` never disagree. `error`, `error_description` and `error_uri` are reserved extension names. The library catches at the endpoint and inspects only the caught exception, never `__cause__` or `__context__`. Errors the client raises carry the upstream mark, set by one private constructor. | Rules 7 to 9. Python users catch by class; dispatch keeps one way to build an error without letting a class and its code drift apart. |
| A final `Secret` type whose `repr`, `str` and format are placeholders and which refuses pickling. The value lives in a closure, so it is not in `__dict__`, `__slots__` or `vars()`; read it through `expose()`. `==` raises `TypeError`: `equals()` and `same_secret()` compare in constant time, and a presented `[REDACTED]` string simply does not match. `BasicAuth.secret` is a `Secret`. | Rule 14. A closure keeps the value out of every generic introspection path (debuggers, `dataclasses.asdict`, loggers that dump attributes); refusing `==` stops a non-constant-time comparison by accident. |
| Protocol text is never handled with `str.strip()`, `str.split()` without a separator, `urllib.parse.parse_qsl`, lenient `base64.b64decode` or default `json.loads`/`json.dumps`; the named rule in `spec/text.yaml` is implemented instead. | Rule 15: each differs from the shared rules (Python's whitespace set, form decoding, base64 leniency, `NaN`, `Infinity` and integers past 2⁵³). |
| URLs are parsed with [`ada-url`](https://pypi.org/project/ada-url/), never `urllib.parse`. A lone surrogate is turned into U+FFFD before parsing, as a JavaScript string becomes a USVString. | Ada is the WHATWG parser Node's `URL` uses, so Python reads redirect URIs, issuers and resources as the TypeScript reference does. The one known difference, an ASCII `xn--` label that is not valid punycode (the wheel accepts it, Node refuses it), is refused in `_url.parse_url` and tested. `urllib.parse` follows RFC 3986 loosely and disagrees on hosts, ports, backslashes and IDNA. |
| The Public Suffix List is generated from the TypeScript snapshot by `scripts/public_suffix.py` into `udibo.oauth2.server.public_suffix`, and a test fails when the two differ. | One list for both languages, refreshed in one place (`pnpm psl:update`). The module is separate so a server without wildcard redirect URIs never loads it. |
| `parse_basic_auth` raises `InvalidClientError` and `try_parse_basic_auth` returns `None`, as in TypeScript. | Rule 5 keeps the reference's names where Python has no reason to differ. |
| Regular expressions over protocol input spell out both letter cases rather than using `re.IGNORECASE`, and use `fullmatch`. Text bound for UTF-8 is encoded as `TextEncoder` does (`text.utf8_encode`), and constant-time comparisons encode with `surrogatepass`, so odd input never raises where a check should answer `False`. | Python's case-insensitive matching folds non-ASCII letters (the Kelvin sign matches `k`), and `$` matches before a trailing newline; both would accept input the other languages refuse. |
| `safe_return_to` and `login_continuation` take keyword arguments in place of the options objects, and `safe_return_to` also refuses a lone surrogate. | A value with a lone surrogate cannot be put in a URL or header; TypeScript returns it and `loginContinuation` then throws `URIError`. Recorded as a learning to take back to the shared rules. |
| `pkce.verify_code_challenge` also checks the verifier's length and characters before comparing; an empty `method` is a method name, not the S256 default. | Safe to check twice: the grant checks the verifier in TypeScript, and a helper that answers `True` for a malformed verifier would invite misuse. The default follows TypeScript's `??`. |
| Standard `logging` under the `udibo.oauth2` logger. | Rule 25. |
| pytest with pytest-asyncio; Hypothesis for properties and parser fuzzing. The contract kit is `udibo.oauth2.testing.contract`, one test per shared case, marked with its id; race cases run as concurrent tasks over independent handles. A stdlib `sqlite3` reference store covers the independent-handle cases. | Rule 20. |
| uv with `exclude-newer = "3 days"`, `uv lock --check` in CI, `uv_build`, ruff, `pip-audit` on the lock, Actions pinned by commit. | The 3-day release-age rule every language follows, and the supply-chain bar of the Rust and Go jobs. |
| Until `udibo-http-error` is on PyPI, development pins it by git revision in `[tool.uv.sources]`; the published dependency is `udibo-http-error>=0.1,<0.2`. | The package cannot be released before its dependency is; the release workflow says so. |

## Gates

CI (`.github/workflows/python.yml`) runs these, ending in one `Python CI` job:

- `uv lock --check`, ruff check and format, strict mypy and pyright, `pip-audit`.
- pytest on CPython 3.11 to 3.15 on Linux and 3.15 on macOS and Windows, with doc tests and a coverage floor.
- `node scripts/export-map.ts --check`: every TypeScript export has a row in [`EXPORTS.md`](EXPORTS.md), and `tests/test_exports.py` imports every Python name an Available row gives.
- `tests/test_zz_inventory.py`: every file in `conformance/vectors/` and `spec/` is replayed by a test or listed as pending in [`VECTORS.md`](VECTORS.md), which only shrinks.
- `scripts/check-consumer.sh`: the wheel and sdist install and import in a fresh environment.
