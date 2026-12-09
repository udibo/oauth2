"""``udibo.oauth2.sync.LoopRunner`` and the WSGI environ reader the sync adapters share."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest

from udibo.oauth2 import sync
from udibo.oauth2._wsgi import headers_from_environ, url_from_environ
from udibo.oauth2.asgi import MalformedRequestError
from udibo.oauth2.sync import LoopRunner, default_runner


async def _loop_of() -> asyncio.AbstractEventLoop:
    return asyncio.get_running_loop()


async def _fail() -> None:
    raise KeyError("boom")


def test_runs_every_call_on_one_loop_in_its_own_thread() -> None:
    runner = LoopRunner()
    try:
        first, second = runner.run(_loop_of()), runner.run(_loop_of())
        assert first is second is runner.loop
        assert runner.loop.is_running()

        async def thread_name() -> str:
            return threading.current_thread().name

        assert runner.run(thread_name()) == "udibo-oauth2-loop"
        with pytest.raises(KeyError, match="boom"):
            runner.run(_fail())
    finally:
        runner.close()
    with pytest.raises(RuntimeError, match="closed"):
        runner.run(_loop_of())


def test_close_cancels_pending_work_and_is_idempotent() -> None:
    runner = LoopRunner()
    started = threading.Event()
    cancelled = threading.Event()

    async def forever() -> None:
        started.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    asyncio.run_coroutine_threadsafe(forever(), runner.loop)
    assert started.wait(5)
    runner.close()
    runner.close()
    assert cancelled.is_set()


async def test_refuses_to_block_on_a_running_loop() -> None:
    own = LoopRunner(asyncio.get_running_loop())
    with pytest.raises(RuntimeError, match="its own loop"):
        own.run(_loop_of())
    other = LoopRunner()
    try:
        with pytest.raises(RuntimeError, match="run_async"):
            other.run(_loop_of())
    finally:
        other.close()


async def test_run_async_awaits_on_the_runners_loop() -> None:
    here = asyncio.get_running_loop()
    own = LoopRunner(here)
    assert await own.run_async(_loop_of()) is here
    other = LoopRunner()
    try:
        assert await other.run_async(_loop_of()) is other.loop is not here
        with pytest.raises(KeyError):
            await other.run_async(_fail())
    finally:
        other.close()
    with pytest.raises(RuntimeError, match="closed"):
        await other.run_async(_loop_of())


async def test_a_given_loop_is_left_running_on_close() -> None:
    here = asyncio.get_running_loop()
    runner = LoopRunner(here)
    runner.close()
    assert runner.closed
    assert not here.is_closed()
    with pytest.raises(RuntimeError, match="closed"):
        await runner.run_async(_loop_of())


def test_a_given_loop_receives_calls_from_other_threads() -> None:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        assert LoopRunner(loop).run(_loop_of()) is loop
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join()
        loop.close()


def test_refuses_what_is_not_a_loop() -> None:
    with pytest.raises(TypeError, match="event loop"):
        LoopRunner(object())  # type: ignore[arg-type]


def test_the_default_runner_is_shared_and_forgotten_in_a_forked_child() -> None:
    runner = default_runner()
    assert default_runner() is runner
    sync._forget_default()  # pyright: ignore[reportPrivateUsage]
    try:
        assert default_runner() is not runner
    finally:
        default_runner().close()
        sync._forget_default()  # pyright: ignore[reportPrivateUsage]


# The WSGI environ -----------------------------------------------------------------


def environ(**values: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "wsgi.url_scheme": "https",
        "HTTP_HOST": "api.example.com",
        "SERVER_NAME": "ignored",
        "SERVER_PORT": "443",
        "SCRIPT_NAME": "",
        "PATH_INFO": "/notes",
        "QUERY_STRING": "",
    }
    base.update(values)
    return base


def test_prefers_the_target_the_server_kept() -> None:
    assert url_from_environ(environ(RAW_URI="/api/%2e%2e/x?a=%20")) == (
        "https://api.example.com/api/%2e%2e/x?a=%20"
    )
    assert url_from_environ(environ(REQUEST_URI="/r?q")) == "https://api.example.com/r?q"


def test_encodes_the_decoded_path_again() -> None:
    # PEP 3333 hands the path as latin-1 decoded bytes.
    path = "/mount/a b/%/é".encode().decode("latin-1")
    url = url_from_environ(environ(SCRIPT_NAME="", PATH_INFO=path, QUERY_STRING="x=1"))
    assert url == "https://api.example.com/mount/a%20b/%25/%C3%A9?x=1"
    assert url_from_environ(environ(PATH_INFO="", SCRIPT_NAME="")) == "https://api.example.com/"


def test_falls_back_to_the_server_name_and_port() -> None:
    assert url_from_environ(environ(HTTP_HOST="", SERVER_NAME="h", SERVER_PORT="8443")) == (
        "https://h:8443/notes"
    )
    assert url_from_environ(environ(HTTP_HOST=None, SERVER_NAME="h", SERVER_PORT="443")) == (
        "https://h/notes"
    )


@pytest.mark.parametrize(
    "values",
    [
        {"wsgi.url_scheme": "ftp"},
        {"HTTP_HOST": "evil.example/path"},
        {"HTTP_HOST": "user@evil.example"},
        {"RAW_URI": "http://evil.example/"},
        {"RAW_URI": "*"},
        {"PATH_INFO": "notes", "SCRIPT_NAME": ""},
    ],
)
def test_refuses_what_it_cannot_represent(values: dict[str, Any]) -> None:
    with pytest.raises(MalformedRequestError):
        url_from_environ(environ(**values))


def test_reads_the_headers() -> None:
    headers = headers_from_environ(
        environ(
            HTTP_X_FORWARDED_FOR="1.2.3.4",
            CONTENT_TYPE="application/json",
            CONTENT_LENGTH="2",
            HTTP_AUTHORIZATION="Bearer t",
        )
    )
    assert ("x-forwarded-for", "1.2.3.4") in headers
    assert ("content-type", "application/json") in headers
    assert ("content-length", "2") in headers
    assert ("authorization", "Bearer t") in headers
    assert ("host", "api.example.com") in headers
    assert not any(
        name == "content-length" for name, _ in headers_from_environ({"CONTENT_LENGTH": ""})
    )


def test_refuses_to_close_from_its_own_loop() -> None:
    runner = LoopRunner()
    try:

        async def close() -> None:
            runner.close()

        with pytest.raises(RuntimeError, match="own loop"):
            runner.run(close())
    finally:
        runner.close()


def test_an_owned_loop_starts_again_in_a_forked_child() -> None:
    runner = LoopRunner()
    parent = runner.loop
    try:
        runner._pid = -1  # pyright: ignore[reportPrivateUsage]  # as if forked
        child = runner.run(_loop_of())
        assert child is not parent
        assert child is runner.loop
    finally:
        runner.close()
        parent.call_soon_threadsafe(parent.stop)


def test_the_default_runner_is_replaced_once_closed() -> None:
    sync._forget_default()  # pyright: ignore[reportPrivateUsage]
    first = default_runner()
    first.close()
    second = default_runner()
    try:
        assert second is not first
        assert second.run(_loop_of()) is second.loop
    finally:
        second.close()
        sync._forget_default()  # pyright: ignore[reportPrivateUsage]
