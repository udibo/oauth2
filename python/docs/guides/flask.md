# Mount an OAuth2 server in Flask

Register an authorization server blueprint with your [Flask app](https://flask.palletsprojects.com/en/stable/blueprints/).
Give it a URL prefix matching the endpoints your clients use. The Flask adapter
runs the asynchronous OAuth services on a shared event loop so successive
requests can use the same stores.

## Exercise the blueprint from a Flask test client

In Python 3.11 or later, install the Flask integration.

```sh
python -m pip install "udibo-oauth2[flask,testing]"
```

Save this as `check_flask.py` and run `python check_flask.py`. It verifies
the route and allowed method before requesting a token, then checks the
token on an API route and through introspection before and after
revocation. Everything stays in process.

```python
import json
from secrets import token_urlsafe

from flask import Flask

from udibo.oauth2 import Client
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.flask import authorization_server_blueprint, endpoint_view, get_context, protect
from udibo.oauth2.http import Request
from udibo.oauth2.server import (
    AuthorizeAuthenticationRequest,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.sync import default_runner
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerGrants,
    create_memory_authorization_server,
)


async def deny_login(request: Request, auth: AuthorizeAuthenticationRequest[Client]) -> None:
    return None


origin = "https://issuer.example"
secret = token_urlsafe(32)
worker = Client(id="reports", grants=("client_credentials",))
runner = default_runner()
fixture = runner.run(
    create_memory_authorization_server(
        issuer=origin,
        grants=MemoryAuthorizationServerGrants(
            authorization_code=False, refresh_token=False, device_code=False
        ),
        clients=[MemoryAuthorizationServerClientSeed(client=worker, secret=secret)],
    )
)
app = Flask(__name__)
app.register_blueprint(
    authorization_server_blueprint(fixture.server, authenticate_user=deny_login),
    url_prefix="/oauth2",
)
discovery = "/.well-known/oauth-authorization-server"
app.add_url_rule(discovery, view_func=endpoint_view(fixture.server, Endpoint.METADATA))
api = ResourceServer(services=ResourceServerServices(token_service=fixture.services.token_service))


@app.get("/reports")
@protect(api)
def reports() -> dict[str, str]:
    return {"client": get_context().client.id}


client = app.test_client()


def is_active(access_token: str) -> bool:
    response = client.post(
        "/oauth2/introspect",
        base_url=origin,
        auth=("reports", secret),
        data={"token": access_token},
    )
    assert response.status_code == 200
    return json.loads(response.data)["active"] is True


try:
    metadata = client.get(discovery, base_url=origin)
    assert json.loads(metadata.data)["token_endpoint"] == origin + "/oauth2/token"
    wrong = client.get("/oauth2/token", base_url=origin)
    assert wrong.status_code == 405 and wrong.headers["Allow"] == "POST"
    token = client.post(
        "/oauth2/token",
        base_url=origin,
        auth=("reports", secret),
        data={"grant_type": "client_credentials"},
    )
    assert token.status_code == 200
    access_token = json.loads(token.data)["access_token"]
    assert is_active(access_token)
    headers = {"Authorization": f"Bearer {access_token}"}
    allowed = client.get("/reports", base_url=origin, headers=headers)
    assert allowed.status_code == 200 and allowed.json == {"client": "reports"}
    revoke = client.post(
        "/oauth2/revoke",
        base_url=origin,
        auth=("reports", secret),
        data={"token": access_token},
    )
    assert revoke.status_code == 200
    assert not is_active(access_token)
    refused = client.get("/reports", base_url=origin, headers=headers)
    assert refused.status_code == 401
    assert "invalid_token" in refused.headers["WWW-Authenticate"]
    print(wrong.status_code, token.status_code, allowed.status_code, refused.status_code)
finally:
    runner.close()
```

The check prints `405 200 200 401`. A 405 with `Allow: POST` means Flask
found the endpoint. Use form-encoded POST requests to obtain or revoke
a token. [Revocation can return 200 even for an unknown token](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2).
The two introspection checks show that the same token changed from active
to inactive.

## Test access again after revocation

Put `@app.get` above `@protect` so Flask registers the guarded function.
The first call to `/reports` returns the client ID from `get_context()`.
The second uses the same authorization header after revocation and gets
a 401 with an `invalid_token` challenge.

The issuer and API consult the same in-memory token store here. A separate
API that verifies JWTs locally may still accept a token until it expires.
If the API needs the issuer's current decision, [check opaque tokens by
introspection](protect-an-api.md#check-opaque-tokens-by-introspection)
and account for any cached responses.

## Move from the test to your application

Register the blueprint in your application factory before the first
request. Keep the runner alive across requests. Closing it in
`teardown_request` would also affect other requests using the same loop.
Use an application shutdown hook to close resources when work has ended.

The test worker has no login screen. To sign in people, supply your
own authentication callback and [configure the server and storage](host-an-authorization-server.md).
The blueprint prefix puts metadata under `/oauth2` too. The separate
metadata view lets clients discover the issuer at the origin.
See [the discovery check in FastAPI](fastapi.md) for the sequence a
client follows.

## Check JWT access tokens from a separate issuer in Flask

When a separate issuer signs access tokens, your Flask API can check
them without hosting the issuer or sharing its token store. Configure
the issuer you trust and the audience that identifies your API.
Pass the required scope as the second positional argument to
`@protect`. Keep `@app.get` above it so Flask registers the guarded view.

Use the [Flask installation](#exercise-the-blueprint-from-a-flask-test-client)
above. Save this as `check_reports.py` and run `python check_reports.py`.
Two test issuers sign JWTs in memory. The reader gets discovery metadata
and signing keys from the trusted issuer through its test transport.
The API and the fixtures share one event loop.

```python
from flask import Flask

from udibo.oauth2 import Client, User
from udibo.oauth2.flask import get_context, protect
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.server import (
    JwksTokenReader,
    JwtAccessTokenClaims,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.sync import LoopRunner
from udibo.oauth2.testing import (
    FakeTenant,
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


def client_for(claims: JwtAccessTokenClaims) -> Client:
    client_id = claims.get("client_id")
    if not client_id:
        raise ValueError("Expected a client ID")
    return Client(id=client_id)


audience = "https://reports.example"
issuer = "https://login.example"
runner = LoopRunner()


async def fixture(origin: str) -> FakeTenant:
    tenant = await create_fake_tenant(issuer=origin)
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    for name, target in (("reports", audience), ("billing", "https://billing.example")):
        await tenant.add_client(
            FakeTenantClient(id=name, access_token_format=AccessTokenFormat.JWT, audience=target)
        )
    return tenant


trusted = runner.run(fixture(issuer))
other = runner.run(fixture("https://other.example"))
reader = JwksTokenReader[Client, User](
    issuer=issuer, audience=audience, get_client=client_for, transport=trusted.transport
)
api = ResourceServer(services=ResourceServerServices(token_service=reader))
app = Flask(__name__)


@app.get("/reports")
@protect(api, "reports:read", runner=runner)
def reports() -> dict[str, str]:
    return {"client": get_context().client.id}


client = app.test_client()


def read(tenant: FakeTenant, name: str, scope: str) -> int:
    request = FakeTenantTokenRequest(client_id=name, user_id="42", scope=scope)
    token = runner.run(tenant.issue_access_token(request))
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/reports", base_url=audience, headers=headers)
    if response.status_code == 200:
        assert response.get_json() == {"client": "reports"}
    return response.status_code


try:
    missing = client.get("/reports", base_url=audience).status_code
    untrusted = read(other, "reports", "reports:read")
    wrong_api = read(trusted, "billing", "reports:read")
    denied = read(trusted, "reports", "reports:write")
    allowed = read(trusted, "reports", "reports:read")
    assert (missing, untrusted, wrong_api, denied, allowed) == (401, 401, 401, 403, 200)
    print(missing, untrusted, wrong_api, denied, allowed)
finally:
    runner.run(reader.aclose())
    runner.close()
```

Expect `401 401 401 403 200`.

| Request | Result |
| --- | --- |
| No token | 401 |
| Another issuer, correct audience and scope | 401 |
| Trusted issuer, billing audience and read scope | 401 |
| Trusted issuer, reports audience and only the write scope | 403 |
| Trusted issuer, reports audience and read scope | 200 with client ID `reports` |

For a deployed API, [check the issuer's token format and signing keys](protect-an-api.md#check-jwt-access-tokens)
and use HTTPS for discovery and key retrieval. Keep the runner open
across requests. The example identifies the calling client. Your view
still needs to check access to individual reports.
