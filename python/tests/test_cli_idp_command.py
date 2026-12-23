"""The ``idp dev`` command: flags, environment variables, the banner and shutdown."""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import sys
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import pytest

from tests._idp import fetch
from udibo.oauth2._crypto.jose import export_signing_key_jwk, generate_signing_key
from udibo.oauth2.cli import _idp, run_cli

ADMIN_TOKEN = "in-process-admin-token"
_LISTENING = re.compile(r"Listening on (http://\S+)")


@dataclass
class RunningIdp:
    url: str
    banner: str
    capsys: pytest.CaptureFixture[str]
    task: asyncio.Task[int]
    stop_event: asyncio.Event
    errors: list[str] = field(default_factory=lambda: [])

    def stderr(self) -> str:
        self.errors.append(self.capsys.readouterr().err)
        return "".join(self.errors)

    async def stop(self) -> int:
        self.stop_event.set()
        return await self.task


@asynccontextmanager
async def started(
    capsys: pytest.CaptureFixture[str], args: Sequence[str]
) -> AsyncGenerator[RunningIdp]:
    stop = asyncio.Event()
    task = asyncio.ensure_future(run_cli(["idp", "dev", "--port", "0", *args], stop=stop))
    out: list[str] = []
    err: list[str] = []
    try:
        for _ in range(500):
            captured = capsys.readouterr()
            out.append(captured.out)
            err.append(captured.err)
            if _LISTENING.search("".join(out)):
                break
            if task.done():
                pytest.fail(f"idp dev exited with {task.result()}:\n{''.join(err)}")
            await asyncio.sleep(0.01)
        banner = "".join(out)
        match = _LISTENING.search(banner)
        assert match, "idp dev never listened"
        await asyncio.sleep(0)
        idp = RunningIdp(match.group(1), banner, capsys, task, stop, err)
        yield idp
    finally:
        stop.set()
        await task


def config_file(tmp_path: Path, config: object) -> str:
    path = tmp_path / "idp.json"
    path.write_text(json.dumps(config))
    return str(path)


async def jwks_kids(url: str) -> list[str]:
    return [key["kid"] for key in (await fetch(f"{url}/jwks")).json()["keys"]]


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IDP_SIGNING_KEY", raising=False)
    monkeypatch.delenv("IDP_ADMIN_TOKEN", raising=False)


class TestIdpDev:
    async def test_signs_with_the_key_in_idp_signing_key_and_says_so(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key = generate_signing_key()
        monkeypatch.setenv("IDP_SIGNING_KEY", json.dumps(export_signing_key_jwk(key)))
        async with started(capsys, ["--admin-token", ADMIN_TOKEN]) as idp:
            assert await jwks_kids(idp.url) == [key.kid]
            assert f"Signing key: loaded from IDP_SIGNING_KEY (kid {key.kid})" in idp.banner
            assert "DEVELOPMENT AND CI ONLY" in idp.banner
            assert "Reachable from: this machine only (loopback)" in idp.banner
            assert "alice@example.com  password: password  sub: user-alice" in idp.banner
            assert "Admin token: from --admin-token (not printed)" in idp.banner
            assert "No IDP_SIGNING_KEY" not in idp.stderr()
            assert await idp.stop() == 0

    async def test_loads_the_signing_key_from_the_config_file(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        key = generate_signing_key()
        path = config_file(tmp_path, {"signingKey": export_signing_key_jwk(key)})
        async with started(capsys, ["--config", path]) as idp:
            assert f"Signing key: loaded from the config file (kid {key.kid})" in idp.banner
            assert await jwks_kids(idp.url) == [key.kid]

    async def test_lets_idp_signing_key_win_over_the_config_file(
        self,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        path = config_file(tmp_path, {"signingKey": export_signing_key_jwk(generate_signing_key())})
        from_environment = generate_signing_key()
        monkeypatch.setenv("IDP_SIGNING_KEY", json.dumps(export_signing_key_jwk(from_environment)))
        async with started(capsys, ["--config", path]) as idp:
            assert await jwks_kids(idp.url) == [from_environment.kid]

    async def test_loads_one_pinned_key_per_algorithm_from_idp_signing_key(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ec = generate_signing_key()
        rsa = generate_signing_key("RS256")
        monkeypatch.setenv(
            "IDP_SIGNING_KEY",
            json.dumps([export_signing_key_jwk(ec), export_signing_key_jwk(rsa)]),
        )
        async with started(capsys, []) as idp:
            assert await jwks_kids(idp.url) == [ec.kid, rsa.kid]
            assert (
                f"Signing keys: loaded from IDP_SIGNING_KEY (ES256 kid {ec.kid}, "
                f"RS256 kid {rsa.kid})"
            ) in idp.banner

    async def test_generates_a_key_for_each_configured_signing_algorithm(
        self,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("IDP_SIGNING_KEY", "")
        path = config_file(tmp_path, {"signingAlgorithms": ["ES256", "RS256"]})
        async with started(capsys, ["--config", path]) as idp:
            assert re.search(
                r"Signing keys: generated \(ES256 kid \S+, RS256 kid \S+\)", idp.banner
            )
            metadata = (await fetch(f"{idp.url}/.well-known/openid-configuration")).json()
            assert metadata["id_token_signing_alg_values_supported"] == ["ES256", "RS256"]

    async def test_warns_that_a_generated_key_changes_on_every_restart(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(capsys, []) as idp:
            assert re.search(r"Signing key: generated \(kid \S+\)", idp.banner)
            assert "No IDP_SIGNING_KEY" in idp.stderr()
            assert "udibo-oauth2 oidc keygen" in idp.stderr()

    @pytest.mark.parametrize(
        ("value", "message"),
        [
            ("not json", "IDP_SIGNING_KEY is not valid JSON"),
            ("[]", "IDP_SIGNING_KEY must hold a private JWK or a non-empty list of them"),
            ('"key"', "IDP_SIGNING_KEY must hold a private JWK or a non-empty list of them"),
            ("[1]", "IDP_SIGNING_KEY must hold a private JWK or a non-empty list of them"),
        ],
    )
    async def test_rejects_an_idp_signing_key_it_cannot_import_before_listening(
        self,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        value: str,
        message: str,
    ) -> None:
        monkeypatch.setenv("IDP_SIGNING_KEY", value)
        assert await run_cli(["idp", "dev", "--port", "0"]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == f"error: {message}\n"

    async def test_takes_the_admin_token_from_idp_admin_token(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("IDP_ADMIN_TOKEN", "from-environment-token")
        async with started(capsys, []) as idp:
            assert "Admin token: from IDP_ADMIN_TOKEN (not printed)" in idp.banner
            assert "from-environment-token" not in idp.banner
            assert (await fetch(f"{idp.url}/__admin/state")).status == 401
            accepted = await fetch(
                f"{idp.url}/__admin/state", headers={"x-admin-token": "from-environment-token"}
            )
            assert accepted.status == 200

    async def test_lets_the_admin_token_flag_win_over_idp_admin_token(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("IDP_ADMIN_TOKEN", "from-environment-token")
        async with started(capsys, ["--admin-token", ADMIN_TOKEN]) as idp:
            assert "Admin token: from --admin-token (not printed)" in idp.banner
            accepted = await fetch(
                f"{idp.url}/__admin/state", headers={"x-admin-token": ADMIN_TOKEN}
            )
            assert accepted.status == 200

    async def test_prints_a_generated_admin_token_and_how_to_choose_one(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(capsys, []) as idp:
            match = re.search(r"Admin token: (\S+)\n", idp.banner)
            assert match
            assert "Set IDP_ADMIN_TOKEN to choose it yourself." in idp.banner
            accepted = await fetch(
                f"{idp.url}/__admin/state", headers={"x-admin-token": match.group(1)}
            )
            assert accepted.status == 200

    async def test_seeds_users_and_clients_from_the_config_file_without_secrets(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        path = config_file(
            tmp_path,
            {
                "users": [{"username": "dev", "password": "pw"}],
                "clients": [
                    {"id": "web", "redirectUris": ["http://localhost:4000/cb"]},
                    {
                        "id": "api",
                        "secret": "shh",
                        "grants": ["client_credentials"],
                        "redirectUris": [],
                    },
                ],
            },
        )
        async with started(capsys, ["--config", path, "--admin-token", ADMIN_TOKEN]) as idp:
            assert "dev  password: (in the config file, not printed)  sub: dev" in idp.banner
            assert "web  public client" in idp.banner
            assert "api  secret: (in the config file, not printed)" in idp.banner
            assert "shh" not in idp.banner
            assert "redirect URIs: (none)" in idp.banner
            state = (
                await fetch(f"{idp.url}/__admin/state", headers={"x-admin-token": ADMIN_TOKEN})
            ).json()
            assert state["users"] == [{"id": "dev", "username": "dev"}]

    async def test_names_each_clients_access_token_format_and_jwt_audience(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        path = config_file(
            tmp_path,
            {
                "users": [],
                "clients": [
                    {"id": "opaque", "grants": ["client_credentials"]},
                    {
                        "id": "jwt",
                        "grants": ["client_credentials"],
                        "accessTokenFormat": "jwt",
                        "audience": "https://api.example.com",
                    },
                ],
            },
        )
        async with started(capsys, ["--config", path, "--admin-token", ADMIN_TOKEN]) as idp:
            assert (
                "opaque  public client\n    grants: client_credentials\n"
                "    redirect URIs: (none)\n    access tokens: opaque"
            ) in idp.banner
            assert "    access tokens: jwt, audience https://api.example.com" in idp.banner
            state = (
                await fetch(f"{idp.url}/__admin/state", headers={"x-admin-token": ADMIN_TOKEN})
            ).json()
            assert [
                (client["id"], client["accessTokenFormat"], client.get("audience"))
                for client in state["clients"]
            ] == [("opaque", "opaque", None), ("jwt", "jwt", "https://api.example.com")]

    async def test_lists_no_users_or_clients_when_the_config_seeds_none(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        path = config_file(tmp_path, {"users": [], "clients": []})
        async with started(capsys, ["--config", path]) as idp:
            assert "Users:\n  (none)" in idp.banner
            assert "Clients:\n  (none)" in idp.banner

    async def test_pins_the_issuer_with_the_issuer_flag(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(capsys, ["--issuer", "https://idp.test"]) as idp:
            assert "Issuer: https://idp.test\n" in idp.banner
            metadata = (await fetch(f"{idp.url}/.well-known/openid-configuration")).json()
            assert metadata["issuer"] == "https://idp.test"

    async def test_derives_the_issuer_from_the_bind_address(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(capsys, []) as idp:
            assert (
                f"Issuer: {idp.url} (derived from the bind address; pin it with --issuer)"
                in idp.banner
            )

    async def test_accepts_flag_equals_value_as_well_as_flag_value(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(
            capsys, ["--hostname=127.0.0.1", "--admin-token=equals-form-token"]
        ) as idp:
            assert "Admin token: from --admin-token" in idp.banner
            accepted = await fetch(
                f"{idp.url}/__admin/state", headers={"x-admin-token": "equals-form-token"}
            )
            assert accepted.status == 200
            assert re.fullmatch(r"http://127\.0\.0\.1:\d+", idp.url)

    @pytest.mark.parametrize(
        ("config", "line"),
        [
            ({"consent": "prompt"}, "Consent: prompted"),
            ({}, "Consent: granted automatically"),
            ({}, "PKCE: required"),
            ({"requirePKCE": False}, "PKCE: optional"),
        ],
    )
    async def test_announces_consent_and_pkce(
        self,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
        config: dict[str, object],
        line: str,
    ) -> None:
        async with started(capsys, ["--config", config_file(tmp_path, config)]) as idp:
            assert line in idp.banner

    async def test_binds_a_non_loopback_address_only_with_the_opt_in_and_warns(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(
            capsys,
            ["--hostname", "0.0.0.0", "--unsafe-remote-access"],
        ) as idp:
            assert "Reachable from: ANY HOST THAT CAN REACH 0.0.0.0" in idp.banner
            assert "WARNING: bound to 0.0.0.0" in idp.stderr()
            assert "not loopback" in idp.stderr()

    async def test_refuses_a_non_loopback_address_without_the_opt_in(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["idp", "dev", "--port", "0", "--hostname", "0.0.0.0"]) == 1
        err = capsys.readouterr().err
        assert re.search(r"refusing to bind 0\.0\.0\.0", err)
        assert "--unsafe-remote-access" in err

    @pytest.mark.parametrize(
        ("args", "message"),
        [
            (["--port", "70000"], "--port must be an integer between 0 and 65535"),
            (["--port", "abc"], "--port must be an integer between 0 and 65535"),
            (["--port", "1.5"], "--port must be an integer between 0 and 65535"),
            (["--port", "-1"], "--port must be an integer between 0 and 65535"),
            (["--port", "٣"], "--port must be an integer between 0 and 65535"),
            (["--port"], "--port requires a value"),
            (["--port="], "--port requires a value"),
            (["--config"], "--config requires a value"),
            (["--unsafe-remote-access=yes"], "unknown option (not shown)"),
            (["--bogus"], "unknown option --bogus"),
            (["--porta", "9000"], "unknown option --porta "),
            (["--admin-tokn=SECRET"], "unknown option (not shown)"),
            (
                ["--admin-token", "--unsafe-remote-access"],
                "--admin-token requires a value, got the option --unsafe-remote-access",
            ),
            (["--admin-token", "short"], "the admin token must be at least 16 characters"),
        ],
    )
    async def test_rejects_bad_arguments(
        self, capsys: pytest.CaptureFixture[str], args: list[str], message: str
    ) -> None:
        assert await run_cli(["idp", "dev", *args]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert message in captured.err

    async def test_reports_a_config_file_that_cannot_be_read(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        missing = str(tmp_path / "missing.json")
        assert await run_cli(["idp", "dev", "--config", missing]) == 1
        assert "cannot read config" in capsys.readouterr().err

    async def test_stops_serving_and_returns_0_once_stop_is_set(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async with started(capsys, []) as idp:
            assert await idp.stop() == 0
            with pytest.raises(aiohttp.ClientConnectionError):
                await fetch(f"{idp.url}/jwks")

    async def test_returns_at_once_when_stop_is_already_set(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        stop = asyncio.Event()
        stop.set()
        assert await run_cli(["idp", "dev", "--port", "0"], stop=stop) == 0
        assert "Listening on" in capsys.readouterr().out

    @pytest.mark.skipif(sys.platform == "win32", reason="no loop signal handlers on Windows")
    async def test_stops_on_sigterm_without_a_stop_event(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        task = asyncio.ensure_future(run_cli(["idp", "dev", "--port", "0"]))
        for _ in range(500):
            if "Listening on" in capsys.readouterr().out:
                break
            await asyncio.sleep(0.01)
        os.kill(os.getpid(), signal.SIGTERM)
        assert await asyncio.wait_for(task, 5) == 0

    async def test_keeps_serving_when_stdout_is_closed(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "stdout", None)
        stop = asyncio.Event()
        stop.set()
        assert await run_cli(["idp", "dev", "--port", "0"], stop=stop) == 0
        assert "warning: could not write the output (EBADF)" in capsys.readouterr().err

    def test_help_names_every_option(self) -> None:
        text = _idp.help_text()
        for flag in (
            "--config",
            "--port",
            "--hostname",
            "--issuer",
            "--admin-token",
            "--unsafe-remote-access",
        ):
            assert flag in text


def _child_environment(**extra: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join(sys.path),
        **{name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ},
        **extra,
    }


@asynccontextmanager
async def idp_process(args: Sequence[str], **env: str) -> AsyncGenerator[tuple[str, str]]:
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "udibo.oauth2.cli",
        "idp",
        "dev",
        "--port",
        "0",
        "--admin-token",
        ADMIN_TOKEN,
        *args,
        env=_child_environment(**env),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert child.stdout is not None
    try:
        banner = ""
        while not (match := _LISTENING.search(banner)):
            line = await asyncio.wait_for(child.stdout.readline(), 30)
            assert line, "idp dev exited before listening"
            banner += line.decode()
        # Read the rest of the banner, which ends with the seeded clients.
        while "Clients:" not in banner:
            banner += (await asyncio.wait_for(child.stdout.readline(), 30)).decode()
        yield match.group(1), banner
    finally:
        child.terminate()
        await child.wait()


async def spawn(*args: str) -> tuple[int, str]:
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "udibo.oauth2.cli",
        *args,
        env=_child_environment(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await child.communicate()
    assert child.returncode is not None
    return child.returncode, stderr.decode()


class TestIdpDevProcess:
    async def test_serves_discovery_signed_by_the_key_in_idp_signing_key(self) -> None:
        key = generate_signing_key()
        async with idp_process([], IDP_SIGNING_KEY=json.dumps(export_signing_key_jwk(key))) as (
            url,
            banner,
        ):
            metadata = (await fetch(f"{url}/.well-known/openid-configuration")).json()
            assert metadata["issuer"] == url
            assert await jwks_kids(url) == [key.kid]
            assert "DEVELOPMENT AND CI ONLY" in banner
            assert "loaded from IDP_SIGNING_KEY" in banner
            assert "Reachable from: this machine only (loopback)" in banner
            assert "Admin token: from --admin-token (not printed)" in banner

    async def test_seeds_the_users_and_clients_from_a_config_file(self, tmp_path: Path) -> None:
        path = config_file(
            tmp_path,
            {
                "users": [{"username": "dev", "password": "pw"}],
                "clients": [{"id": "web", "redirectUris": ["http://localhost:4000/cb"]}],
            },
        )
        async with idp_process(["--config", path]) as (url, banner):
            state = (
                await fetch(f"{url}/__admin/state", headers={"x-admin-token": ADMIN_TOKEN})
            ).json()
            assert state["users"] == [{"id": "dev", "username": "dev"}]
            assert state["clients"][0]["id"] == "web"
            assert state["clients"][0]["confidential"] is False
            assert "dev  password: (in the config file, not printed)" in banner

    async def test_exits_with_the_config_error_when_the_file_is_malformed(
        self, tmp_path: Path
    ) -> None:
        code, stderr = await spawn("idp", "dev", "--config", config_file(tmp_path, {"port": -1}))
        assert code == 1
        assert "config.port must be an integer" in stderr

    async def test_refuses_a_non_loopback_bind_without_the_unsafe_opt_in(self) -> None:
        code, stderr = await spawn("idp", "dev", "--port", "0", "--hostname", "0.0.0.0")
        assert code == 1
        assert "refusing to bind 0.0.0.0" in stderr
        assert "--unsafe-remote-access" in stderr
