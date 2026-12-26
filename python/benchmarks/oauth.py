"""Run from python/ with uv run python -m benchmarks.oauth [case ...]."""

import asyncio
import base64
import cProfile
import gc
import platform
import secrets
import statistics
import subprocess
import sys
import timeit
import tracemalloc
from datetime import timedelta

from tests import _server_fixtures as fixtures
from tests import test_token_readers as jwt
from udibo.oauth2 import (
    AccessDeniedError,
    AuthorizationCode,
    InvalidTokenError,
    RefreshToken,
    Secret,
)
from udibo.oauth2._crypto import jose
from udibo.oauth2._crypto.password import Pbkdf2PasswordHasher
from udibo.oauth2.bff import EncryptedCookieSessionStore, SessionData
from udibo.oauth2.client import DpopProofClaims, create_dpop_proof, generate_dpop_key
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.server import (
    DpopOptions,
    MemoryDpopReplayStore,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import ManualClock


async def _grant(name, count):
    setup = fixtures.create_test_server()
    stores = setup.services
    await stores.add_test_data()
    auth = fixtures.basic_auth_header(fixtures.TEST_CLIENT.id, "secret")
    requests = []
    for _ in range(count):
        value = secrets.token_urlsafe()
        if name == "code":
            await stores.authorization_code_service.save(
                AuthorizationCode(
                    code=Secret(value),
                    client=fixtures.TEST_CLIENT,
                    user=fixtures.TEST_USER,
                    expires_at=stores.clock.now() + timedelta(minutes=10),
                )
            )
            fields = {"grant_type": "authorization_code", "code": value}
        elif name == "refresh":
            await stores.token_service.save_refresh_token(
                RefreshToken(
                    refresh_token=Secret(value),
                    access_token=Secret(secrets.token_urlsafe()),
                    client=fixtures.TEST_CLIENT,
                    user=fixtures.TEST_USER,
                )
            )
            fields = {"grant_type": "refresh_token", "refresh_token": value}
        else:
            fields = {"grant_type": "client_credentials"}
        requests.append(fixtures.token_request(fields, auth))

    async def issue():
        for request in requests:
            response = await setup.server.handle_token_request(request)
            if response.status != 200:
                raise RuntimeError(response.status)

    return issue


def _signature(token, count):
    public = jose.public_key_from_jwk(jwt.ES_A.public_jwk, "ES256")
    message, encoded = token.rsplit(".", 1)
    payload = message.encode()
    signature = base64.urlsafe_b64decode(encoded + "==")

    async def verify():
        for _ in range(count):
            if not jose.verify_signature("ES256", public, payload, signature):
                raise RuntimeError("bad signature")

    return verify


async def _prepare(name, count):
    clock = ManualClock(jwt.NOW)
    if name in ("code", "refresh", "credentials"):
        return await _grant(name, count)
    if name == "cookie":
        store = EncryptedCookieSessionStore(secret=secrets.token_urlsafe(), clock=clock)
        cookie = await store.create(
            SessionData(
                tokens=TokenBundle(access_token=Secret("access")),
                refresh_token=Secret("refresh"),
                user={"sub": "user-1"},
                created_at=jwt.NOW,
                updated_at=jwt.NOW,
            )
        )

        async def session():
            for _ in range(count):
                data = await store.read(cookie)
                if data is None or not await store.update(cookie, data):
                    raise RuntimeError("cookie refused")

        return session

    if name == "password":
        hasher = Pbkdf2PasswordHasher()

        async def password():
            for _ in range(count):
                await hasher.hash("benchmark")

        return password

    key = generate_dpop_key()
    options = DpopOptions(replay_store=MemoryDpopReplayStore(clock=clock), clock=clock)
    transport = jwt.published(jwt.ES_A)
    reader = jwt.reader(transport, clock)
    api = ResourceServer(
        origin=jwt.AUDIENCE,
        services=ResourceServerServices(token_service=reader),
        clock=clock,
        dpop=options if name == "dpop" else None,
    )
    token = jwt.sign(jwt.ES_A, jwt.claims())
    await reader.get_token(token)
    if name == "signature":
        return _signature(token, count)

    if name == "dpop":
        token = jwt.sign(jwt.ES_A, jwt.claims(cnf={"jkt": jose.jwk_thumbprint(key.public_jwk)}))
        proof = DpopProofClaims(method="GET", url=jwt.AUDIENCE, access_token=token)
        inputs = [
            fixtures.get_request(
                jwt.AUDIENCE,
                {
                    "authorization": "DPoP " + token,
                    "dpop": create_dpop_proof(key, proof, clock=clock),
                },
            )
            for _ in range(count)
        ]
    else:
        if name == "expired":
            token = jwt.sign(jwt.ES_A, jwt.claims(exp=int(jwt.NOW.timestamp()) - 45))
        if name == "broken":
            token = "broken"
        headers = {} if name == "missing" else {"authorization": "Bearer " + token}
        inputs = [fixtures.get_request(jwt.AUDIENCE, headers)] * count

    async def authenticate():
        expected = {
            "missing": AccessDeniedError,
            "broken": InvalidTokenError,
            "expired": InvalidTokenError,
        }.get(name)
        for request in inputs:
            try:
                await api.authenticate(request)
            except (AccessDeniedError, InvalidTokenError) as error:
                if not isinstance(error, expected or ()):
                    raise
            else:
                if expected:
                    raise RuntimeError("accepted invalid credentials")
        if len(transport.requests) != 1:
            raise RuntimeError("unexpected JWKS fetch")

    return authenticate


def _startup():
    code = "import timeit; print(timeit.timeit('import udibo.oauth2', number=1))"
    return statistics.median(
        float(subprocess.check_output([sys.executable, "-c", code]))  # noqa: S603 - fixed script
        for _ in range(7)
    )


def _run(runner, name):
    count = {"password": 2, "missing": 20000, "broken": 10000, "dpop": 500}.get(name, 1500)

    def measure(profile=False):
        if name == "load":
            return _startup()
        operation = runner.run(_prepare(name, count))
        if profile:
            profiler = cProfile.Profile()
            profiler.runcall(runner.run, operation())
            profiler.dump_stats(name + ".prof")
            return None
        return timeit.timeit(lambda: runner.run(operation()), number=1) / count

    measure()
    previous = measure()
    print(name, previous * 1e6, "us", flush=True)
    for _ in range(15):
        current = measure()
        print(name, round(1 / current, 2), "ops/s", round(current * 1e6, 2), "us", flush=True)
        if abs(current / previous - 1) < 0.05:
            print("mean", name, 2 / (current + previous), flush=True)
            if name != "load":
                measure(profile=True)
            return
        previous = current
    raise RuntimeError("unstable " + name)


def _memory(runner):
    batch = runner.run(_prepare("bearer", 10000))
    runner.run(batch())
    tracemalloc.start()
    for index in range(11):
        gc.collect()
        print(index * 10000, tracemalloc.get_traced_memory(), flush=True)
        if index < 10:
            runner.run(batch())
    for stat in tracemalloc.take_snapshot().statistics("lineno")[:10]:
        print(stat)
    tracemalloc.stop()


if __name__ == "__main__":
    print(platform.platform(), sys.version)
    with asyncio.Runner() as loop:
        cases = [
            "bearer",
            "signature",
            "dpop",
            "code",
            "refresh",
            "credentials",
            "cookie",
            "missing",
            "broken",
            "expired",
            "password",
            "load",
            "memory",
        ]
        for case in sys.argv[1:] or cases:
            if case not in cases:
                raise SystemExit(f"Unknown case {case}. Choose from {cases}")
            if case == "memory":
                _memory(loop)
            else:
                _run(loop, case)
