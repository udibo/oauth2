"""Ported from ``typescript/src/cli/rotate.test.ts`` and ``rotate-write-failure.test.ts``."""

from __future__ import annotations

import asyncio
import errno
import io
import json
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from udibo.oauth2._crypto.jose import (
    SigningAlgorithm,
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
)
from udibo.oauth2.cli import _rotate, run_cli
from udibo.oauth2.server import RotatingSigningKeyProvider

ALGORITHMS = "ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87"
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")


def private_jwk(alg: SigningAlgorithm = "ES256") -> dict[str, Any]:
    return dict(export_signing_key_jwk(generate_signing_key(alg)))


def write_keys(directory: Path, value: object) -> str:
    path = directory / "keys.json"
    path.write_text(json.dumps(value))
    return str(path)


def read_key_set(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    value: dict[str, list[dict[str, Any]]] = json.loads(Path(path).read_text())
    return value


def rotate(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = asyncio.run(run_cli(["oidc", "rotate", *args]))
    out, err = capsys.readouterr()
    return code, out.removesuffix("\n"), err.removesuffix("\n")


def test_promotes_a_new_key_and_moves_the_old_one_to_previous(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "udibo.oauth2.cli._rotate._now", lambda: datetime(2026, 12, 4, 5, tzinfo=UTC)
    )
    old = private_jwk()
    keys = write_keys(tmp_path, old)
    out = tmp_path / "rotated.json"

    code, stdout, stderr = rotate(
        capsys, "--keys", keys, "--out", str(out), "--token-lifetime", "3600"
    )

    assert code == 0
    assert stdout == ""
    assert old["d"] not in stderr
    rotated = read_key_set(out)
    assert len(rotated["current"]) == 1
    assert rotated["current"][0]["alg"] == "ES256"
    assert rotated["current"][0]["kid"] != old["kid"]
    assert isinstance(rotated["current"][0]["d"], str)
    assert rotated["previous"] == [old]
    assert (
        f"Rotated the ES256 signing key: kid {rotated['current'][0]['kid']} now signs, "
        f"kid {old['kid']} is previous."
    ) in stderr
    assert (
        f"Remove kid {old['kid']} from previous no earlier than 2026-12-04T06:05:00.000Z"
    ) in stderr
    assert rotated["current"][0]["d"] not in stderr
    if sys.platform != "win32":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert out.read_text().endswith("}\n")


def test_writes_a_key_set_the_rotating_provider_loads(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = private_jwk()
    keys = write_keys(tmp_path, old)
    Path(keys).chmod(0o644)

    code, _, _ = rotate(capsys, "--keys", keys, "--out", keys, "--token-lifetime", "60")

    assert code == 0
    if sys.platform != "win32":
        assert stat.S_IMODE(Path(keys).stat().st_mode) == 0o600
    rotated = read_key_set(keys)
    provider = RotatingSigningKeyProvider(
        current=[import_signing_key_jwk(jwk) for jwk in rotated["current"]],
        previous=[import_signing_key_jwk(jwk) for jwk in rotated["previous"]],
    )
    assert asyncio.run(provider.get_signing_key()).kid == rotated["current"][0]["kid"]
    published = asyncio.run(provider.get_public_jwks())["keys"]
    assert [key["kid"] for key in published] == [rotated["current"][0]["kid"], old["kid"]]


def test_rotates_only_the_alg_key_and_keeps_earlier_previous_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    es256, rs256, retired = private_jwk(), private_jwk("RS256"), private_jwk()
    keys = write_keys(tmp_path, {"current": [es256, rs256], "previous": [retired]})
    out = tmp_path / "rotated.json"

    code, _, _ = rotate(
        capsys, "--keys", keys, "--out", str(out), "--alg", "RS256", "--token-lifetime", "600"
    )

    assert code == 0
    rotated = read_key_set(out)
    assert rotated["current"][0] == es256
    assert rotated["current"][1]["alg"] == "RS256"
    assert rotated["current"][1]["kid"] != rs256["kid"]
    assert rotated["previous"] == [rs256, retired]


def test_accepts_a_list_and_rotates_the_default_key_without_alg(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    es256, rs256 = private_jwk(), private_jwk("RS256")
    keys = write_keys(tmp_path, [rs256, es256])
    out = tmp_path / "rotated.json"

    assert (rotate(capsys, "--keys", keys, "--out", str(out), "--token-lifetime", "60"))[0] == 0
    rotated = read_key_set(out)
    assert rotated["current"][0]["alg"] == "RS256"
    assert rotated["current"][0]["kid"] != rs256["kid"]
    assert rotated["current"][1] == es256
    assert rotated["previous"] == [rs256]


def test_prints_the_set_on_stdout_only_with_the_stdout_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = private_jwk()
    keys = write_keys(tmp_path, old)

    code, stdout, _ = rotate(capsys, "--keys", keys, "--stdout", "--token-lifetime", "60")

    assert code == 0
    printed = json.loads(stdout)
    assert printed["previous"] == [old]
    assert printed["current"][0]["kid"] != old["kid"]
    assert json.loads(Path(keys).read_text()) == old


def test_refuses_malformed_input_and_arguments_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jwk = private_jwk()
    good = write_keys(tmp_path, jwk)
    out = str(tmp_path / "rotated.json")
    not_json = tmp_path / "not.json"
    not_json.write_text("{")
    public_only = tmp_path / "public.json"
    public_only.write_text(json.dumps({k: v for k, v in jwk.items() if k != "d"}))
    empty_current = tmp_path / "empty.json"
    empty_current.write_text(json.dumps({"current": []}))
    not_a_set = tmp_path / "string.json"
    not_a_set.write_text(json.dumps("not a key"))
    bad_previous = tmp_path / "bad-previous.json"
    bad_previous.write_text(json.dumps({"current": [jwk], "previous": jwk}))
    not_a_jwk = tmp_path / "not-a-jwk.json"
    not_a_jwk.write_text(json.dumps([jwk, 42]))
    not_utf8 = tmp_path / "latin1.json"
    not_utf8.write_bytes(b'{"kty": "\xe9"}')
    missing = str(tmp_path / "missing.json")
    base = ["--out", out, "--token-lifetime", "60"]
    pasted = json.dumps(jwk)
    lifetime = (
        "--token-lifetime must be a positive whole number of seconds up to 315360000 "
        "(10 years), got: "
    )

    cases: list[tuple[list[str], str]] = [
        (["--out", out, "--token-lifetime", "60"], "oidc rotate needs --keys <file>"),
        (["--keys", good, "--out", out], "oidc rotate needs --token-lifetime <seconds>"),
        (["--keys", good, "--out", out, "--token-lifetime", "soon"], f"{lifetime}soon"),
        (["--keys", good, "--out", out, "--token-lifetime", "0"], f"{lifetime}0"),
        (["--keys", good, "--out", out, "--token-lifetime", "060"], f"{lifetime}060"),
        (["--keys", good, "--out", out, "--token-lifetime", "٣"], f"{lifetime}(not shown)"),
        (
            ["--keys", good, "--token-lifetime", "60"],
            "oidc rotate writes private keys: pass --out <file>, or --stdout to print them",
        ),
        (
            ["--keys", good, *base, "--alg", "HS256"],
            f"oidc rotate --alg must be one of {ALGORITHMS}, got: HS256",
        ),
        (
            ["--keys", good, *base, "--alg", "RS256"],
            "the key set has no current RS256 key to rotate",
        ),
        (["--keys", good, *base, "--force"], "oidc rotate does not take --force"),
        (["--keys", str(not_json), *base], f"{not_json} is not JSON"),
        (["--keys", str(not_utf8), *base], f"{not_utf8} is not JSON"),
        (
            ["--keys", str(public_only), *base],
            f"{public_only} must hold private signing keys: current[0] has no private key",
        ),
        (
            ["--keys", str(empty_current), *base],
            f"{empty_current} must list at least one current key",
        ),
        (
            ["--keys", str(not_a_set), *base],
            f"{not_a_set} must hold a JWK, a list of JWKs, or {{ current, previous }}",
        ),
        (["--keys", str(bad_previous), *base], f"{bad_previous} previous must be a list of JWKs"),
        (["--keys", str(not_a_jwk), *base], f"{not_a_jwk} must hold JWK objects"),
        (["--keys", missing, *base], "could not read the --keys file (ENOENT)"),
        (["--keys", str(tmp_path), *base], "could not read the --keys file (EISDIR)"),
        (
            [
                "--keys",
                good,
                "--out",
                str(tmp_path / "no-such-dir" / "out.json"),
                "--token-lifetime",
                "60",
            ],
            "could not write the --out file (ENOENT)",
        ),
        (["--keys", good, *base, "--alg"], "--alg needs a value"),
        (["--keys", good, "--out", "--stdout", "--token-lifetime", "60"], "--out needs a value"),
        (["--keys", good, "--out", out, "--token-lifetime", "315360001"], f"{lifetime}315360001"),
        (
            ["--keys", pasted, "--stdout", "--token-lifetime", "60"],
            "--keys takes the path of a key set file, not the key itself",
        ),
        ([pasted, "--stdout", "--token-lifetime", "60"], "oidc rotate does not take (not shown)"),
        (
            ["--keys", good, *base, "--alg", pasted],
            f"oidc rotate --alg must be one of {ALGORITHMS}, got: (not shown)",
        ),
        (
            ["--keys", good, "--out", out, "--token-lifetime", pasted],
            f"{lifetime}(not shown)",
        ),
    ]
    for args, message in cases:
        code, stdout, stderr = rotate(capsys, *args)
        assert code == 1, args
        assert stdout == "", args
        assert stderr == f"error: {message}", args
        assert jwk["d"] not in stderr
    assert not Path(out).exists()


def test_takes_flag_equals_value_a_single_current_key_and_keys_without_alg(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rs256 = {k: v for k, v in private_jwk("RS256").items() if k != "alg"}
    es256 = {k: v for k, v in private_jwk().items() if k != "alg"}
    single = write_keys(tmp_path, {"current": rs256})
    out = tmp_path / "rotated.json"

    code, _, _ = rotate(capsys, f"--keys={single}", f"--out={out}", "--token-lifetime=60")
    assert code == 0
    from_single = read_key_set(out)
    assert len(from_single["current"]) == 1
    assert from_single["current"][0]["alg"] == "RS256"
    assert from_single["previous"] == [rs256]

    both = write_keys(tmp_path, [rs256, es256])
    code, stdout, _ = rotate(
        capsys, "--keys", both, "--stdout", "--alg", "ES256", "--token-lifetime", "60"
    )
    assert code == 0
    printed = json.loads(stdout)
    assert printed["current"][0] == rs256
    assert printed["current"][1]["alg"] == "ES256"
    assert printed["previous"] == [es256]


def test_refuses_an_out_that_is_not_a_regular_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    out = tmp_path / "a-directory"
    out.mkdir()

    code, _, stderr = rotate(capsys, "--keys", keys, "--out", str(out), "--token-lifetime", "60")

    assert code == 1
    assert stderr == "error: --out must be a regular file or a new path"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["a-directory", "keys.json"]


def test_refuses_a_current_key_with_no_alg_that_is_neither_rsa_nor_p256(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p384 = {k: v for k, v in private_jwk().items() if k != "alg"} | {"crv": "P-384"}
    keys = write_keys(tmp_path, {"current": [private_jwk(), p384]})

    code, stdout, stderr = rotate(capsys, "--keys", keys, "--stdout", "--token-lifetime", "60")

    assert code == 1
    assert stdout == ""
    assert stderr == f'error: {keys} current[1] has no alg; add the key\'s "alg"'


def test_prints_the_set_and_writes_the_same_set_to_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    out = tmp_path / "rotated.json"

    code, stdout, _ = rotate(
        capsys, "--keys", keys, "--out", str(out), "--stdout", "--token-lifetime", "60"
    )

    assert code == 0
    assert json.loads(stdout) == read_key_set(out)


@POSIX
def test_says_which_mode_the_rewritten_out_lost(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    Path(keys).chmod(0o640)

    code, _, stderr = rotate(capsys, "--keys", keys, "--out", keys, "--token-lifetime", "60")

    assert code == 0
    assert stat.S_IMODE(Path(keys).stat().st_mode) == 0o600
    assert (
        "\nThe rewritten key file is private to this user (mode 600); it had mode 640. "
        "Restore what the service that reads it needs."
    ) in stderr


@POSIX
def test_says_which_owner_and_group_the_rewritten_out_lost(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    Path(keys).chmod(0o600)
    real_lstat = os.lstat

    def lstat(path: str) -> os.stat_result:
        result = real_lstat(path)
        if path != keys:
            return result
        fields = list(result)
        fields[stat.ST_UID] = result.st_uid + 1
        fields[stat.ST_GID] = result.st_gid + 1
        return os.stat_result(fields)

    monkeypatch.setattr("udibo.oauth2.cli._rotate.os.lstat", lstat)
    code, _, stderr = rotate(capsys, "--keys", keys, "--out", keys, "--token-lifetime", "60")

    assert code == 0
    uid, gid = os.getuid() + 1, os.getgid() + 1  # type: ignore[attr-defined,unused-ignore]
    assert f"it had owner {uid}, group {gid}." in stderr


@POSIX
def test_says_nothing_about_permissions_when_out_was_already_private(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    Path(keys).chmod(0o600)

    code, _, stderr = rotate(capsys, "--keys", keys, "--out", keys, "--token-lifetime", "60")

    assert code == 0
    assert "rewritten key file" not in stderr


def test_names_a_key_without_kid_by_its_thumbprint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = {k: v for k, v in private_jwk().items() if k != "kid"}
    keys = write_keys(tmp_path, old)

    code, _, stderr = rotate(capsys, "--keys", keys, "--stdout", "--token-lifetime", "60")

    assert code == 0
    kid = import_signing_key_jwk(old).kid
    assert f"kid {kid} is previous." in stderr
    assert f"Remove kid {kid} from previous" in stderr


@POSIX
def test_refuses_a_symlinked_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keys = write_keys(tmp_path, private_jwk())
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_text("keep me")
    link = tmp_path / "out.json"
    link.symlink_to(elsewhere)

    code, _, stderr = rotate(capsys, "--keys", keys, "--out", str(link), "--token-lifetime", "60")

    assert code == 1
    assert stderr == "error: --out is a symlink; pass the path of the file itself"
    assert elsewhere.read_text() == "keep me"
    assert link.is_symlink()


def test_removes_the_temporary_file_when_writing_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())

    def no_space(_source: str, _target: str) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("udibo.oauth2.cli._rotate.os.replace", no_space)
    code, _, stderr = rotate(
        capsys, "--keys", keys, "--out", str(tmp_path / "rotated.json"), "--token-lifetime", "60"
    )

    assert code == 1
    assert stderr == "error: could not write the --out file (ENOSPC)"
    assert [path.name for path in tmp_path.iterdir()] == ["keys.json"]


@pytest.mark.parametrize(("alg", "shown"), [("PS256", "PS256"), ('{"d":"x"}', "(not shown)")])
def test_refuses_a_default_key_it_cannot_generate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], alg: str, shown: str
) -> None:
    keys = write_keys(tmp_path, private_jwk() | {"alg": alg})

    code, stdout, stderr = rotate(capsys, "--keys", keys, "--stdout", "--token-lifetime", "60")

    assert (code, stdout) == (1, "")
    assert stderr == f"error: the default key's alg is not one oidc rotate can generate: {shown}"


def test_refuses_a_key_to_rotate_that_does_not_import(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk() | {"d": "not-a-key-secret"})
    out = tmp_path / "rotated.json"

    code, stdout, stderr = rotate(
        capsys, "--keys", keys, "--out", str(out), "--stdout", "--token-lifetime", "60"
    )

    assert (code, stdout) == (1, "")
    assert stderr == "error: the key to rotate is not a valid ES256 private JWK"
    assert not out.exists()


def test_keeps_json_values_as_json_stringify_writes_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    retired = {"kty": "oct", "note": "\ud800", "n": 1.0}
    keys = write_keys(tmp_path, {"current": [private_jwk()], "previous": [retired]})
    out = tmp_path / "rotated.json"

    code, _, _ = rotate(capsys, "--keys", keys, "--out", str(out), "--token-lifetime", "60")

    assert code == 0
    text = out.read_bytes().decode("utf-8")
    assert '"note": "\\ud800"' in text
    assert '"n": 1\n' in text
    assert "\r" not in text
    assert sorted(path.name for path in tmp_path.iterdir()) == ["keys.json", "rotated.json"]


def test_refuses_a_key_set_past_one_mebibyte(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = tmp_path / "keys.json"
    keys.write_text(" " * (1024 * 1024) + json.dumps(private_jwk()))

    code, _, stderr = rotate(capsys, "--keys", str(keys), "--stdout", "--token-lifetime", "60")

    assert code == 1
    assert stderr == "error: could not read the --keys file (EFBIG)"


def test_syncs_the_file_before_replacing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    calls: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(descriptor: int) -> None:
        calls.append("fsync")
        real_fsync(descriptor)

    def replace(source: str, target: str) -> None:
        calls.append("replace")
        real_replace(source, target)

    monkeypatch.setattr("udibo.oauth2.cli._rotate.os.fsync", fsync)
    monkeypatch.setattr("udibo.oauth2.cli._rotate.os.replace", replace)
    code, _, _ = rotate(capsys, "--keys", keys, "--out", keys, "--token-lifetime", "60")

    assert code == 0
    assert calls == ["fsync", "replace"]


@POSIX
def test_writes_mode_600_whatever_the_umask(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    out = tmp_path / "rotated.json"
    previous = os.umask(0o477)
    try:
        code, _, _ = rotate(capsys, "--keys", keys, "--out", str(out), "--token-lifetime", "60")
    finally:
        os.umask(previous)

    assert code == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_removes_the_temporary_file_when_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())

    def interrupted(_descriptor: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("udibo.oauth2.cli._rotate.os.fsync", interrupted)
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(
            run_cli(
                [
                    "oidc",
                    "rotate",
                    "--keys",
                    keys,
                    "--out",
                    str(tmp_path / "rotated.json"),
                    "--token-lifetime",
                    "60",
                ]
            )
        )
    assert [path.name for path in tmp_path.iterdir()] == ["keys.json"]


class _Broken(io.StringIO):
    def write(self, _text: str) -> int:
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")


def test_reports_success_even_when_the_summary_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    monkeypatch.setattr(sys, "stderr", _Broken())

    code = asyncio.run(
        run_cli(["oidc", "rotate", "--keys", keys, "--out", keys, "--token-lifetime", "60"])
    )

    assert code == 0
    assert len(read_key_set(keys)["previous"]) == 1


def test_fails_when_the_printed_set_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = write_keys(tmp_path, private_jwk())
    errors = io.StringIO()
    monkeypatch.setattr(sys, "stdout", _Broken())
    monkeypatch.setattr(sys, "stderr", errors)

    code = asyncio.run(
        run_cli(["oidc", "rotate", "--keys", keys, "--stdout", "--token-lifetime", "60"])
    )

    assert code == 1
    assert errors.getvalue() == "error: could not write the output (EPIPE)\n"


def test_names_a_directory_eisdir_where_windows_reports_eacces(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> io.BufferedReader:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(_rotate, "open", refuse, raising=False)
    code, _, stderr = rotate(capsys, "--keys", str(tmp_path), "--stdout", "--token-lifetime", "60")
    assert code == 1
    assert stderr == "error: could not read the --keys file (EISDIR)"
    code, _, stderr = rotate(
        capsys, "--keys", str(tmp_path / "missing.json"), "--stdout", "--token-lifetime", "60"
    )
    assert code == 1
    assert stderr == "error: could not read the --keys file (EACCES)"
