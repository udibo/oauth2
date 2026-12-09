"""Checks the BFF's defaults against ``spec/bff.yaml``, as ``go/bff/spec_test.go`` does.

The rules are behavior over HTTP, which the BFF conformance scenarios check
(``conformance/bff_harness.py``); this module checks that every rule and
default names scenarios that exist, and that every scenario is named.
"""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from udibo.oauth2.bff import Bff, MemoryAuthRequestStorageFactory, MemorySessionStore

from ._bff import App, Fixture, build_fixture, complete_login, set_cookies
from ._shared import CONFORMANCE, spec

BFF = spec("bff.yaml")


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def _default_bff(fixture: Fixture) -> Bff:
    """A BFF with every option the spec covers left at its default."""
    return Bff(
        client=fixture.client,
        session_store=MemorySessionStore(clock=fixture.clock),
        auth_request_storage=MemoryAuthRequestStorageFactory(clock=fixture.clock),
        clock=fixture.clock,
    )


def _cookie(cookies: list[str], name: str) -> dict[str, str]:
    for cookie in cookies:
        first, *attributes = [part.strip() for part in cookie.split(";")]
        if first.split("=", 1)[0] == name:
            parsed = {"": first}
            for attribute in attributes:
                key, _, value = attribute.partition("=")
                parsed[key.lower()] = value
            return parsed
    raise AssertionError(f"no {name} cookie in {cookies}")


async def test_the_defaults_are_the_spec_values(fixture: Fixture) -> None:
    bff = _default_bff(fixture)
    app = App(bff)
    login = await app.request("/auth/login")
    login_state = _cookie(set_cookies(login), bff.login_state_cookie_name)
    callback = await complete_login(fixture, app)
    session = _cookie(set_cookies(callback), bff.cookie_name)
    got: dict[str, Any] = {
        "login_path": bff.paths.login,
        "callback_path": bff.paths.callback,
        "session_path": bff.paths.session,
        "logout_path": bff.paths.logout,
        "backchannel_path": bff.paths.backchannel,
        "session_cookie": bff.cookie_name,
        "login_state_cookie": bff.login_state_cookie_name,
        "session_cookie_same_site": session["samesite"],
        "login_state_cookie_same_site": login_state["samesite"],
        "csrf_enabled": bff.csrf_header_name is not None,
        "csrf_header": bff.csrf_header_name,
        "rp_initiated_logout": bff._rp_initiated_logout,  # pyright: ignore[reportPrivateUsage]
        "backchannel_logout": bff.owns_path(bff.paths.backchannel),
    }
    for default in BFF["defaults"]:
        name = default["name"]
        assert name in got, f"Python does not check default {name}"
        assert got.pop(name) == default["value"], name
    assert got == {}, f"Python checks defaults spec/bff.yaml does not list: {sorted(got)}"


def _scenario_ids() -> set[str]:
    ids: set[str] = set()
    for path in sorted((CONFORMANCE / "bff-scenarios").glob("*.yaml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        ids.update(scenario["id"] for scenario in document["scenarios"])
    assert ids, "no BFF scenarios"
    return ids


def test_every_rule_and_default_names_existing_scenarios() -> None:
    named: set[str] = set()
    rules: set[str] = set()
    for rule in BFF["rules"]:
        assert rule["id"] not in rules, f"rule {rule['id']} is repeated"
        assert rule["rule"], f"rule {rule['id']} is empty"
        assert rule["checked_by"], f"rule {rule['id']} names no scenario"
        rules.add(rule["id"])
        named.update(rule["checked_by"])
    for default in BFF["defaults"]:
        named.update(default["checked_by"])
    scenarios = _scenario_ids()
    assert named - scenarios == set(), "spec/bff.yaml names missing scenarios"
    assert scenarios - named == set(), "scenarios check nothing spec/bff.yaml lists"
