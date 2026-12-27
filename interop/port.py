import sys, asyncio, json, base64
from urllib.parse import urlsplit
from udibo.oauth2.client import *
from udibo.oauth2.server.introspection_token_reader import IntrospectionTokenReader
from udibo.oauth2.transport import AiohttpTransport


def ask(line):
    print(line, flush=True)
    return input()


async def run(n, issuer, scope, mode):
    rt, ts = MemoryRefreshTokenStorage(), MemoryTokenStorage()
    async with DirectClient(
        client_id="lab",
        client_secret="lab-secret",
        issuer=issuer,
        redirect_uri="http://127.0.0.1:9100/cb",
        scope=scope,
        allow_insecure_endpoints=True,
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=rt,
        token_storage=ts,
    ) as c:
        m = await c.discover()

        async def login():
            u = (await c.login(prompt="consent" if n == "op" else None)).url
            await c.handle_authorization_callback(urlsplit(ask(u)).query)
            id = (await ts.get()).id_token.expose()
            assert (await c.verify_id_token(id))["sub"] == (await c.get_user_info())[
                "sub"
            ]
            return json.loads(base64.urlsafe_b64decode(id.split(".")[0] + "==="))["kid"]

        kid = await login()
        print(n, "signed login userinfo")
        for _ in range(2):
            before = (await rt.get()).expose()
            await c.refresh()
            assert before != (await rt.get()).expose()
        print(n, "rotated twice")
        transport = AiohttpTransport(allow_private_network=True)
        async with IntrospectionTokenReader(
            introspection_endpoint=m.get(
                "introspection_endpoint",
                "http://127.0.0.1:4445/admin/oauth2/introspect",
            ),
            client_id="lab",
            client_secret="lab-secret",
            get_client=lambda d: d,
            transport=transport,
        ) as reader:
            assert await reader.get_token((await c.get_access_token()).expose())
            assert not await reader.get_token("invalid")
        await transport.aclose()
        assert ask("api " + n + " " + (await c.get_access_token()).expose()) == "ok"
        print(n, "api")
        end = (await c.logout(return_to="http://127.0.0.1:9100/done")).url
        assert end and ask(end).endswith("/done")
        if mode == "switch":
            assert not await ts.get() and not await rt.get()
            return
        assert ask("rotate " + n) == "ok"
        assert await login() != kid
        print(n, "keys OK")


asyncio.run(run(*sys.argv[1:]))
