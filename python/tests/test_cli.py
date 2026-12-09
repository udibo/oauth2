"""Ported from ``typescript/src/cli/mod.test.ts`` (the ``oidc keygen`` and command-table cases)."""

from __future__ import annotations

import base64
import importlib
import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from udibo.oauth2._crypto import jose
from udibo.oauth2._crypto.jose import (
    generate_signing_key,
    import_signing_key_jwk,
    sign_jwt,
    verify_jwt,
)
from udibo.oauth2.cli import main, run_cli
from udibo.oauth2.cli._arguments import looks_like_json, shown_argument

ALGORITHMS = "ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87"


def spawn_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "udibo.oauth2.cli", *args],
        cwd=cwd,
        env={
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join(sys.path),
            # Windows needs SYSTEMROOT to load its socket provider.
            **{name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ},
        },
        capture_output=True,
        text=True,
        check=False,
    )


class TestKeygenProcess:
    def test_prints_a_jwk_the_signing_key_loader_imports_and_signs_with(self) -> None:
        result = spawn_cli("oidc", "keygen")
        assert result.returncode == 0
        key = import_signing_key_jwk(json.loads(result.stdout))
        payload = verify_jwt(sign_jwt(key, {"sub": "user-1"}), key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-1"

    def test_prints_the_jwk_as_a_single_env_var_safe_line(self) -> None:
        stdout = spawn_cli("oidc", "keygen").stdout
        assert stdout.count("\n") == 1
        assert stdout.endswith("\n")
        assert json.dumps(json.loads(stdout), separators=(",", ":")) == stdout.rstrip("\n")

    def test_emits_a_kid_so_the_published_jwks_keeps_it_across_boots(self) -> None:
        jwk = json.loads(spawn_cli("oidc", "keygen").stdout)
        assert isinstance(jwk["kid"], str)
        assert (jwk["alg"], jwk["crv"]) == ("ES256", "P-256")
        assert isinstance(jwk["d"], str)
        assert import_signing_key_jwk(jwk).kid == jwk["kid"]

    def test_keeps_operator_guidance_on_stderr(self) -> None:
        result = spawn_cli("oidc", "keygen")
        assert "OIDC_SIGNING_KEY" in result.stderr
        assert "never commit it" in result.stderr
        assert json.loads(result.stdout)["d"] not in result.stderr

    def test_writes_only_the_key_to_stdout_when_stderr_is_closed(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os, runpy, sys; os.close(2); sys.stderr = None; "
                "sys.argv = ['udibo-oauth2', 'oidc', 'keygen']; "
                "runpy.run_module('udibo.oauth2.cli', run_name='__main__')",
            ],
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": os.pathsep.join(sys.path),
                # Windows needs SYSTEMROOT to load its socket provider.
                **{name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ},
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0
        assert result.stdout.count("\n") == 1
        assert json.loads(result.stdout)["alg"] == "ES256"

    def test_fails_when_stdout_is_closed(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os, runpy, sys; os.close(1); sys.stdout = None; "
                "sys.argv = ['udibo-oauth2', 'oidc', 'keygen']; "
                "runpy.run_module('udibo.oauth2.cli', run_name='__main__')",
            ],
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": os.pathsep.join(sys.path),
                # Windows needs SYSTEMROOT to load its socket provider.
                **{name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ},
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 1
        assert result.stderr == "error: could not write the output (EBADF)\n"

    def test_writes_nothing_to_disk(self, tmp_path: Path) -> None:
        assert spawn_cli("oidc", "keygen", cwd=tmp_path).returncode == 0
        assert list(tmp_path.iterdir()) == []

    def test_the_console_script_entry_point_runs(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["oidc", "keygen"]) == 0
        assert json.loads(capsys.readouterr().out)["alg"] == "ES256"


class TestKeygen:
    async def test_prints_the_private_jwk_on_stdout_and_guidance_on_stderr(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["oidc", "keygen"]) == 0
        out, err = capsys.readouterr()
        assert out.count("\n") == 1
        jwk = json.loads(out)
        assert import_signing_key_jwk(jwk).kid == jwk["kid"]
        assert f"kid {jwk['kid']}" in err
        assert jwk["d"] not in err

    async def test_generates_a_different_key_on_every_run(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        await run_cli(["oidc", "keygen"])
        first = json.loads(capsys.readouterr().out)
        await run_cli(["oidc", "keygen"])
        second = json.loads(capsys.readouterr().out)
        assert first["kid"] != second["kid"]
        assert first["d"] != second["d"]

    async def test_generates_an_rs256_key(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert await run_cli(["oidc", "keygen", "--alg", "RS256"]) == 0
        out, err = capsys.readouterr()
        jwk = json.loads(out)
        assert jwk["kty"] == "RSA"
        assert import_signing_key_jwk(jwk).alg == "RS256"
        assert f"Generated an RS256 OIDC signing key (kid {jwk['kid']})" in err

    async def test_accepts_alg_equals_and_refuses_an_algorithm_it_cannot_generate(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["oidc", "keygen", "--alg=ES256"]) == 0
        assert json.loads(capsys.readouterr().out)["kty"] == "EC"
        assert await run_cli(["oidc", "keygen", "--alg", "HS256"]) == 1
        assert capsys.readouterr().err == (
            f"error: oidc keygen --alg must be one of {ALGORITHMS}, got: HS256\n"
        )
        assert await run_cli(["oidc", "keygen", "--alg"]) == 1
        assert "takes only --alg" in capsys.readouterr().err

    async def test_rejects_arguments_instead_of_guessing(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["oidc", "keygen", "--out", "key.json"]) == 1
        out, err = capsys.readouterr()
        assert out == ""
        assert "takes only --alg" in err

    async def test_does_not_repeat_an_argument_that_looks_like_a_pasted_key(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pasted = '{"kty":"EC","d":"private-scalar"}'
        encoded = base64.b64encode(pasted.encode()).decode()
        assert await run_cli(["oidc", "keygen", pasted]) == 1
        assert await run_cli(["oidc", "keygen", "--alg", f"'{pasted}'"]) == 1
        assert await run_cli(["oidc", encoded]) == 1
        lines = capsys.readouterr().err.splitlines()
        assert lines[0] == (
            "error: oidc keygen takes only --alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>, "
            "got: (not shown)"
        )
        assert lines[1] == (
            f"error: oidc keygen --alg must be one of {ALGORITHMS}, got: (not shown)"
        )
        assert lines[2].startswith('error: unknown command "oidc (not shown)"')
        assert "private-scalar" not in "\n".join(lines)

    async def test_reports_a_command_failure_by_its_text(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(_alg: str = "ES256") -> jose.SigningKey:
            raise UnsupportedAlgorithm("entropy exhausted")

        monkeypatch.setattr("udibo.oauth2.cli._keygen.generate_signing_key", fail)
        assert await run_cli(["oidc", "keygen"]) == 1
        assert capsys.readouterr().err == "error: entropy exhausted\n"

    @pytest.mark.parametrize("alg", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    async def test_prints_an_ml_dsa_private_jwk_in_seed_form(
        self, alg: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        try:
            generate_signing_key(alg)  # type: ignore[arg-type]
        except UnsupportedAlgorithm:  # pragma: no cover - cryptography 48 wheels have ML-DSA
            pytest.skip("this OpenSSL has no ML-DSA")
        assert await run_cli(["oidc", "keygen", "--alg", alg]) == 0
        out, err = capsys.readouterr()
        jwk = json.loads(out)
        assert (jwk["kty"], jwk["alg"]) == ("AKP", alg)
        assert isinstance(jwk["priv"], str)
        key = import_signing_key_jwk(jwk)
        assert (key.alg, key.kid) == (alg, jwk["kid"])
        payload = verify_jwt(sign_jwt(key, {"sub": "user-1"}), key.public_jwk)
        assert payload is not None
        assert f"Generated an {alg} OIDC signing key (kid {jwk['kid']})." in err
        assert jwk["priv"] not in err


class TestRunCli:
    async def test_prints_usage_to_stderr_and_fails_without_a_command(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli([]) == 1
        out, err = capsys.readouterr()
        assert out == ""
        assert "oidc keygen" in err

    async def test_lists_every_command_in_usage_on_stdout(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["--help"]) == 0
        out, err = capsys.readouterr()
        assert err == ""
        assert "oidc keygen" in out
        assert "oidc rotate" in out

    async def test_treats_help_after_a_command_as_a_help_request(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["oidc", "keygen", "--help"]) == 0
        assert "Usage:" in capsys.readouterr().out

    async def test_prints_a_commands_options_for_help_after_its_name(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["oidc", "rotate", "--help"]) == 0
        rotate_help = capsys.readouterr().out
        for flag in ("--keys", "--out", "--stdout", "--token-lifetime", "--alg"):
            assert flag in rotate_help, flag
        assert await run_cli(["oidc", "keygen", "-h"]) == 0
        assert "--alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>" in capsys.readouterr().out
        assert await run_cli(["oidc", "-h"]) == 0
        assert "Commands:" in capsys.readouterr().out

    async def test_prints_the_package_version(self, capsys: pytest.CaptureFixture[str]) -> None:
        for flag in ("--version", "-V"):
            assert await run_cli([flag]) == 0
        expected = f"udibo-oauth2 {version('udibo-oauth2')}"
        assert capsys.readouterr().out.splitlines() == [expected, expected]

    async def test_fails_on_an_unknown_command(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert await run_cli(["oidc", "revoke"]) == 1
        out, err = capsys.readouterr()
        assert out == ""
        assert 'unknown command "oidc revoke"' in err
        assert "oidc keygen" in err

    async def test_takes_the_version_flag_only_on_its_own(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert await run_cli(["--version", "oidc"]) == 1
        assert "unknown command" in capsys.readouterr().err


class TestArguments:
    @pytest.mark.parametrize(
        ("value", "shown"),
        [
            ("ES256", "ES256"),
            ("--token-lifetime", "--token-lifetime"),
            ("3600", "3600"),
            ("a" * 32, "a" * 32),
            ("a" * 33, "(not shown)"),
            ('{"d":"x"}', "(not shown)"),
            ("a b", "(not shown)"),
            ("", "(not shown)"),
            ("é", "(not shown)"),
            ("abc\n", "(not shown)"),
        ],
    )
    def test_repeats_only_short_plain_values(self, value: str, shown: str) -> None:
        assert shown_argument(value) == shown

    @pytest.mark.parametrize(
        ("value", "expected"),
        [("{}", True), ("  [1]", True), ("\n{", True), ("keys.json", False), ("", False)],
    )
    def test_recognizes_a_json_value(self, value: str, expected: bool) -> None:
        assert looks_like_json(value) is expected


def test_runs_as_a_module(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["udibo-oauth2", "--version"])
    monkeypatch.delitem(sys.modules, "udibo.oauth2.cli.__main__", raising=False)
    with pytest.raises(SystemExit) as exited:
        importlib.import_module("udibo.oauth2.cli.__main__")
    assert exited.value.code == 0
    assert capsys.readouterr().out.startswith("udibo-oauth2 ")


async def test_reports_a_closed_stdout_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdout", None)
    assert await run_cli(["--version"]) == 1
    assert capsys.readouterr().err == "error: could not write the output (EBADF)\n"


async def test_writes_nothing_when_stderr_is_closed_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stderr", None)
    assert await run_cli(["oidc", "keygen"]) == 0
    assert capsys.readouterr().out.count("\n") == 1
