"""The revocation endpoint (RFC 7009), with rotated-out refresh tokens.

Ported from the ``handleRevocationRequest`` tests in
``typescript/src/server/authorization-server.test.ts``.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest

from tests._server_fixtures import (
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    TestServer,
    TestServices,
    basic_auth_header,
    body_of,
    create_test_server,
    create_test_services,
    form_request,
    get_request,
    token_request,
)
from udibo.oauth2 import Client, RefreshToken, Secret, Token, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    RefreshTokenGrant,
    RotatedOutRevocationEvent,
    TokenReuseEvent,
    TokenTypeHint,
)
from udibo.oauth2.testing import MemoryTokenStore

REVOKE = "http://localhost/revoke"


def revoke_request(
    fields: dict[str, str], credentials: tuple[str, str] | None = ("client-1", "secret")
) -> Request:
    return form_request(
        REVOKE, fields, None if credentials is None else basic_auth_header(*credentials)
    )


class TestHandleRevocationRequest:
    @pytest.fixture
    async def setup(self) -> TestServer:
        setup = create_test_server()
        await setup.services.add_test_data()
        return setup

    async def test_refuses_a_get(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(get_request(REVOKE))
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_request"

    async def test_refuses_another_content_type(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(
            Request(
                method="POST",
                url=REVOKE,
                headers=(
                    *basic_auth_header("client-1", "secret").items(),
                    ("content-type", "application/json"),
                ),
                body=b'{"token":"revoke-me"}',
            )
        )
        assert response.status == 400
        body = body_of(response)
        assert body["error"] == "invalid_request"
        assert "content-type" in body["error_description"]

    async def test_requires_client_authentication(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(
            revoke_request({"token": "test"}, None)
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"

    async def test_requires_the_token_parameter(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(revoke_request({}))
        assert response.status == 400
        assert body_of(response)["error_description"] == "token parameter required"

    async def test_revokes_the_token_and_answers_200(self, setup: TestServer) -> None:
        await setup.services.token_service.save(
            Token(
                access_token=Secret("revoke-me"),
                access_token_expires_at=setup.services.clock.now() + timedelta(hours=1),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_revocation_request(
            revoke_request({"token": "revoke-me"})
        )
        assert response.status == 200
        assert response.body == b""
        assert await setup.services.token_service.get_token("revoke-me") is None

    async def test_answers_200_for_an_unknown_token(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(
            revoke_request({"token": "non-existent"})
        )
        assert response.status == 200

    async def test_revokes_a_refresh_token_named_by_its_hint(self, setup: TestServer) -> None:
        now = setup.services.clock.now()
        await setup.services.token_service.save_refresh_token(
            RefreshToken(
                access_token=Secret("access-123"),
                access_token_expires_at=now + timedelta(hours=1),
                refresh_token=Secret("refresh-revoke"),
                refresh_token_expires_at=now + timedelta(days=1),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_revocation_request(
            revoke_request({"token": "refresh-revoke", "token_type_hint": "refresh_token"})
        )
        assert response.status == 200
        assert await setup.services.token_service.get_refresh_token("refresh-revoke") is None

    async def test_leaves_another_clients_token_live(self, setup: TestServer) -> None:
        other = Client(id="client-2", grants=("refresh_token",))
        await setup.services.client_service.add(other, "other-secret")
        await setup.services.token_service.save(
            Token(access_token=Secret("theirs"), client=other, user=TEST_USER)
        )
        response = await setup.server.handle_revocation_request(revoke_request({"token": "theirs"}))
        assert response.status == 200
        assert await setup.services.token_service.get_token("theirs") is not None

    async def test_refuses_a_repeated_token(self, setup: TestServer) -> None:
        response = await setup.server.handle_revocation_request(
            form_request(
                REVOKE, [("token", "a"), ("token", "b")], basic_auth_header("client-1", "secret")
            )
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "token parameter must not be repeated"


OTHER_CLIENT = Client(id="client-2", grants=("refresh_token",))
PUBLIC_CLIENT = Client(id="public-1", grants=("refresh_token",))
OTHER_PUBLIC_CLIENT = Client(id="public-2", grants=("refresh_token",))


@dataclass
class Rotating:
    server: AuthorizationServer[Client, User]
    services: TestServices
    reuse_events: list[str] = field(default_factory=lambda: [])
    revocation_events: list[RotatedOutRevocationEvent[Client, User]] = field(
        default_factory=lambda: []
    )

    @property
    def tokens(self) -> MemoryTokenStore[Client, User]:
        return self.services.token_service

    async def issue_family(
        self, client: Client = TEST_CLIENT, family_id: str | None = None
    ) -> RefreshToken[Client, User]:
        now = self.services.clock.now()
        original: RefreshToken[Client, User] = RefreshToken(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=now + timedelta(hours=1),
            refresh_token=Secret(str(uuid.uuid4())),
            refresh_token_expires_at=now + timedelta(days=1),
            family_id=family_id or str(uuid.uuid4()),
            client=client,
            user=TEST_USER,
        )
        await self.tokens.save_refresh_token(original)
        return original

    async def refresh(
        self, refresh_token: str, credentials: tuple[str, str] = ("client-1", "secret")
    ) -> Response:
        return await self.server.handle_token_request(
            token_request(
                {"grant_type": "refresh_token", "refresh_token": refresh_token},
                basic_auth_header(*credentials),
            )
        )

    async def rotate(
        self, refresh_token: str, credentials: tuple[str, str] = ("client-1", "secret")
    ) -> dict[str, Any]:
        response = await self.refresh(refresh_token, credentials)
        assert response.status == 200, response.body
        body: dict[str, Any] = body_of(response)
        return body

    async def revoke(
        self, fields: dict[str, str], credentials: tuple[str, str] = ("client-1", "secret")
    ) -> Response:
        return await self.server.handle_revocation_request(revoke_request(fields, credentials))


async def rotating_server(
    *,
    replay_grace_seconds: float = 0,
    on_rotated_out_revocation: Any = None,
    token_store: type[MemoryTokenStore[Client, User]] | None = None,
) -> Rotating:
    services = create_test_services()
    if token_store is not None:
        services.token_service = token_store(
            client_service=services.client_service,
            user_service=services.user_service,
            authorization_code_service=services.authorization_code_service,
            clock=services.clock,
        )
    await services.add_test_data()
    await services.client_service.add(OTHER_CLIENT, "other-secret")
    await services.client_service.add(PUBLIC_CLIENT)
    await services.client_service.add(OTHER_PUBLIC_CLIENT)
    reuse: list[str] = []
    revocations: list[RotatedOutRevocationEvent[Client, User]] = []

    def on_reuse(event: TokenReuseEvent[Client, User]) -> None:
        reuse.append(event.family_id)

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        on_rotated_out_revocation=on_rotated_out_revocation or revocations.append,
        grants=AuthorizationServerGrants(
            refresh_token=RefreshTokenGrant(
                replay_grace=timedelta(seconds=replay_grace_seconds),
                on_token_reuse=on_reuse,
                clock=services.clock,
            )
        ),
        clock=services.clock,
    )
    return Rotating(server, services, reuse, revocations)


class TestRotatedOutRefreshToken:
    @pytest.mark.parametrize("hint", [None, "refresh_token", "access_token"])
    async def test_revokes_the_live_successor(self, hint: str | None) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family()
        successor = await rotating.rotate(original.refresh_token.expose())
        fields = {"token": original.refresh_token.expose()}
        if hint:
            fields["token_type_hint"] = hint
        response = await rotating.revoke(fields)
        assert response.status == 200
        assert response.body == b""
        # A sign-out that presents the rotated-out token must still end the
        # session its successor carries.
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is None
        assert await rotating.tokens.get_token(successor["access_token"]) is None
        refused = await rotating.refresh(successor["refresh_token"])
        assert refused.status == 400
        assert body_of(refused)["error"] == "invalid_grant"

    async def test_revokes_the_successor_when_rotation_wins_the_race(self) -> None:
        seen: dict[str, Any] = {}

        class Racing(MemoryTokenStore[Client, User]):
            async def revoke(self, value: str, token_type: TokenTypeHint, /) -> bool:
                if value == seen.get("original") and "successor" not in seen:
                    seen["successor"] = await seen["rotating"].rotate(value)
                return await super().revoke(value, token_type)

        rotating = await rotating_server(token_store=Racing)
        seen["rotating"] = rotating
        original = await rotating.issue_family()
        seen["original"] = original.refresh_token.expose()
        response = await rotating.revoke(
            {"token": original.refresh_token.expose(), "token_type_hint": "refresh_token"}
        )
        assert response.status == 200
        successor = seen["successor"]
        # A revoke that lost the race to rotation must still end the family.
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is None
        assert await rotating.tokens.get_token(successor["access_token"]) is None

    async def test_reports_the_revoked_family_once_and_never_as_reuse(self) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family()
        await rotating.rotate(original.refresh_token.expose())
        await rotating.revoke({"token": original.refresh_token.expose()})
        assert [
            (event.family_id, event.client.id, event.user and event.user.id, event.family_revoked)
            for event in rotating.revocation_events
        ] == [(original.family_id, TEST_CLIENT.id, TEST_USER.id, True)]
        # A sign-out that races a refresh is not a replay.
        assert rotating.reuse_events == []

    async def test_reports_family_revoked_false_when_nothing_was_live(self) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family()
        await rotating.rotate(original.refresh_token.expose())
        assert original.family_id is not None
        await rotating.tokens.revoke_family(original.family_id)
        await rotating.revoke({"token": original.refresh_token.expose()})
        assert [event.family_revoked for event in rotating.revocation_events] == [False]

    async def test_reports_nothing_for_live_foreign_or_otherwise_revoked_tokens(self) -> None:
        rotating = await rotating_server()
        live = await rotating.issue_family()
        foreign = await rotating.issue_family(OTHER_CLIENT)
        await rotating.rotate(foreign.refresh_token.expose(), ("client-2", "other-secret"))
        revoked = await rotating.issue_family()
        await rotating.tokens.revoke(revoked.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN)
        await rotating.revoke({"token": live.refresh_token.expose()})
        await rotating.revoke({"token": foreign.refresh_token.expose()})
        await rotating.revoke({"token": revoked.refresh_token.expose()})
        assert rotating.revocation_events == []

    async def test_still_revokes_and_answers_200_when_the_hook_raises(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def broken(_event: object) -> None:
            raise RuntimeError("audit sink down")

        rotating = await rotating_server(on_rotated_out_revocation=broken)
        original = await rotating.issue_family()
        successor = await rotating.rotate(original.refresh_token.expose())
        with caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"):
            response = await rotating.revoke({"token": original.refresh_token.expose()})
        assert response.status == 200
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is None
        assert [record.message for record in caplog.records] == [
            "on_rotated_out_revocation hook failed"
        ]

    async def test_revokes_every_later_generation(self) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family()
        second = await rotating.rotate(original.refresh_token.expose())
        third = await rotating.rotate(second["refresh_token"])
        await rotating.revoke({"token": original.refresh_token.expose()})
        assert await rotating.tokens.get_refresh_token(third["refresh_token"]) is None

    async def test_revokes_the_family_inside_the_replay_grace(self) -> None:
        rotating = await rotating_server(replay_grace_seconds=30)
        original = await rotating.issue_family()
        successor = await rotating.rotate(original.refresh_token.expose())
        await rotating.revoke({"token": original.refresh_token.expose()})
        # The grace excuses a straggling refresh, never a sign-out.
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is None
        assert rotating.reuse_events == []

    async def test_revokes_the_family_after_the_grace_excused_a_straggler(self) -> None:
        rotating = await rotating_server(replay_grace_seconds=30)
        original = await rotating.issue_family()
        successor = await rotating.rotate(original.refresh_token.expose())
        tombstone = await rotating.tokens.get_revoked_refresh_token(original.refresh_token.expose())
        assert tombstone is not None
        assert await rotating.tokens.is_within_replay_grace(tombstone, 30)
        straggler = await rotating.refresh(original.refresh_token.expose())
        assert straggler.status == 400
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is not None
        await rotating.revoke({"token": original.refresh_token.expose()})
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is None
        assert rotating.reuse_events == []

    async def test_leaves_the_family_of_another_clients_token_alone(self) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family(OTHER_CLIENT)
        successor = await rotating.rotate(
            original.refresh_token.expose(), ("client-2", "other-secret")
        )
        response = await rotating.revoke(
            {"token": original.refresh_token.expose(), "token_type_hint": "refresh_token"}
        )
        assert response.status == 200
        assert response.body == b""
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is not None
        following = await rotating.refresh(successor["refresh_token"], ("client-2", "other-secret"))
        assert following.status == 200

    async def test_does_not_cascade_from_a_token_revoked_other_than_by_rotation(self) -> None:
        rotating = await rotating_server()
        revoked = await rotating.issue_family()
        sibling = await rotating.issue_family(TEST_CLIENT, revoked.family_id)
        await rotating.tokens.revoke(revoked.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN)
        response = await rotating.revoke(
            {"token": revoked.refresh_token.expose(), "token_type_hint": "refresh_token"}
        )
        assert response.status == 200
        assert await rotating.tokens.get_refresh_token(sibling.refresh_token.expose()) is not None

    async def test_leaves_the_family_of_another_public_clients_token_alone(self) -> None:
        rotating = await rotating_server()
        original = await rotating.issue_family(PUBLIC_CLIENT)
        rotated = await rotating.server.handle_token_request(
            token_request(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": original.refresh_token.expose(),
                    "client_id": PUBLIC_CLIENT.id,
                }
            )
        )
        assert rotated.status == 200
        successor = body_of(rotated)
        response = await rotating.server.handle_revocation_request(
            form_request(
                REVOKE,
                {"token": original.refresh_token.expose(), "client_id": OTHER_PUBLIC_CLIENT.id},
            )
        )
        assert response.status == 200
        assert response.body == b""
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is not None

    async def test_does_not_cascade_from_a_rotated_out_token_without_a_family(self) -> None:
        rotating = await rotating_server()
        now = rotating.services.clock.now()

        def familyless(client: Client) -> RefreshToken[Client, User]:
            return RefreshToken(
                access_token=Secret(str(uuid.uuid4())),
                access_token_expires_at=now + timedelta(hours=1),
                refresh_token=Secret(str(uuid.uuid4())),
                refresh_token_expires_at=now + timedelta(days=1),
                client=client,
                user=TEST_USER,
            )

        lone = familyless(TEST_CLIENT)
        bystander = familyless(OTHER_CLIENT)
        await rotating.tokens.save_refresh_token(lone)
        await rotating.tokens.save_refresh_token(bystander)
        successor = await rotating.rotate(lone.refresh_token.expose())
        tombstone = await rotating.tokens.get_revoked_refresh_token(lone.refresh_token.expose())
        assert tombstone is not None
        assert tombstone.rotated_at is not None
        assert tombstone.family_id is None
        await rotating.revoke({"token": lone.refresh_token.expose()})
        # A tombstone without a family names no family to end.
        assert await rotating.tokens.get_refresh_token(bystander.refresh_token.expose()) is not None
        assert await rotating.tokens.get_refresh_token(successor["refresh_token"]) is not None
