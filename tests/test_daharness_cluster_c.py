"""Regression tests for daharness Cluster C fixes ([R20]-[R25], [R28], [R29], think-fence)."""

from __future__ import annotations

import asyncio
import json
import time
from unittest.mock import AsyncMock

import httpx
import pytest

from daharness import chat_proxy, codemode
from daharness.chat_proxy import ThinkStreamSplitter, _stream_or_fetch_completion
from daharness.codemode import (
    MAX_EVENTS_PER_CELL,
    MAX_STORE_BUCKETS,
    CellEventLog,
    CodemodeService,
    parse_cell_options,
)


# --- [R20] console/output running byte caps at ingestion ---------------------


def test_codemode_caps_console_and_output_at_ingestion():
    svc = CodemodeService(dispatch_fn=AsyncMock())

    async def _run():
        loop = asyncio.get_running_loop()
        cell = codemode._ActiveCell(
            cell_id="c-cap",
            agent_id="test-agent",
            turn_key="t1",
            chat_id=None,
            scope_mode="pure",
            store_key=("test-agent", "t1"),
            event_log=CellEventLog(cell_id="c-cap", agent_id="test-agent"),
            done_future=loop.create_future(),
            max_output_tokens=256,  # -> 1024 bytes cap
        )
        svc._active["c-cap"] = cell
        for _ in range(5):
            await svc._handle_message(
                {"type": "output", "kind": "console", "cell_id": "c-cap", "text": "x" * 600}
            )
            await svc._handle_message(
                {"type": "output", "kind": "text", "cell_id": "c-cap", "text": "y" * 600}
            )
        assert cell.console_truncated is True
        assert cell.output_truncated is True
        assert cell.console_bytes <= 1024
        assert cell.output_bytes <= 1024

    asyncio.run(_run())


# --- [R21] bounded SSE line length & tool_calls id/name caps -----------------


def test_chat_proxy_bounds_sse_line_and_tool_call_id_name():
    class _HugeStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"data: " + b"a" * (chat_proxy._MAX_SSE_LINE_BYTES + 100)

        async def aclose(self) -> None:
            pass

    def _huge_line_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_HugeStream(),
        )

    def _huge_name_handler(_req: httpx.Request) -> httpx.Response:
        frame = {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_1",
                                "function": {
                                    "name": "n" * (chat_proxy._MAX_STREAM_TOOL_NAME_CHARS + 5)
                                },
                            }
                        ]
                    }
                }
            ]
        }
        body = f"data: {json.dumps(frame)}\n\ndata: [DONE]\n\n".encode()
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    def _huge_id_handler(_req: httpx.Request) -> httpx.Response:
        frame = {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "i" * (chat_proxy._MAX_STREAM_TOOL_ID_CHARS + 5),
                                "function": {"name": "ok"},
                            }
                        ]
                    }
                }
            ]
        }
        body = f"data: {json.dumps(frame)}\n\ndata: [DONE]\n\n".encode()
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    async def _run(handler):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return [
                ev
                async for ev in _stream_or_fetch_completion(
                    client, "http://llm.test/v1/chat/completions", {}, {"model": "m", "messages": []}
                )
            ]

    ev_line = asyncio.run(_run(_huge_line_handler))
    assert ev_line[-1]["kind"] == "error" and "SSE line" in ev_line[-1]["message"]

    ev_name = asyncio.run(_run(_huge_name_handler))
    assert ev_name[-1]["kind"] == "error" and "name" in ev_name[-1]["message"]

    ev_id = asyncio.run(_run(_huge_id_handler))
    assert ev_id[-1]["kind"] == "error" and "id" in ev_id[-1]["message"]


# --- [R22] parse_cell_options rejects non-int / bool @options values ---------


@pytest.mark.parametrize(
    "pragma",
    [
        '{"timeout_ms": "fast"}',
        '{"timeout_ms": null}',
        '{"timeout_ms": true}',
        '{"memory_limit_mb": 1.5}',
        '{"max_output_tokens": false}',
        '{"interrupt_budget": "10"}',
    ],
)
def test_parse_cell_options_rejects_bad_pragma_ints(pragma):
    _opts, err = parse_cell_options(f"// @options: {pragma}\nreturn 1;")
    assert err is not None
    assert "integer" in err


# --- [R23] queued duplicate cell_id rejected & cancelled queued logs close ---


def test_codemode_queued_duplicate_and_cancel_closes_event_log():
    svc = CodemodeService(dispatch_fn=AsyncMock(), max_workers=1)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def _fake_ensure():
        return None

    async def _fake_send(msg):
        if msg.get("type") == "start" and msg.get("cell_id") == "c-hold":
            entered.set()
            await release.wait()

    svc._ensure_supervisor = _fake_ensure  # type: ignore[method-assign]
    svc._send_supervisor = _fake_send  # type: ignore[method-assign]

    async def _run():
        t_hold = asyncio.create_task(svc.execute("return 1;", agent_id="agent-a", cell_id="c-hold"))
        await entered.wait()

        t_q1 = asyncio.create_task(svc.execute("return 2;", agent_id="agent-a", cell_id="c-dup"))
        await asyncio.sleep(0.02)

        # Duplicate queued cell_id must fail fast instead of hanging.
        dup_res = await svc.execute("return 3;", agent_id="agent-a", cell_id="c-dup")
        assert dup_res["status"] == "error"
        assert "Duplicate" in dup_res["error"]["message"]

        # Cancelling the queued task must mark its event log done.
        t_q1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_q1
        q_log = svc.get_event_log("c-dup")
        assert q_log is not None and q_log.done is True

        release.set()
        await svc.cancel_cell("c-hold", "cleanup")
        await t_hold

    asyncio.run(_run())


# --- [R24] cancel_cell is idempotent across _send_supervisor errors & races --


def test_cancel_cell_finalizes_on_send_error_and_emits_single_done():
    svc = CodemodeService(dispatch_fn=AsyncMock())

    async def _boom_send(_msg):
        raise BrokenPipeError("supervisor pipe closed")

    svc._send_supervisor = _boom_send  # type: ignore[method-assign]

    async def _run():
        loop = asyncio.get_running_loop()
        log = CellEventLog(cell_id="c-race", agent_id="test-agent")
        cell = codemode._ActiveCell(
            cell_id="c-race",
            agent_id="test-agent",
            turn_key="t1",
            chat_id=None,
            scope_mode="pure",
            store_key=("test-agent", "t1"),
            event_log=log,
            done_future=loop.create_future(),
        )
        svc._active["c-race"] = cell
        assert await svc.cancel_cell("c-race", "stop") is True
        assert "c-race" not in svc._active
        # Second finalize call must not emit a duplicate done event.
        await svc._finalize_cell(cell, ok=True, value=42)
        done_events = [e for e in log.events if e.get("type") == "done"]
        assert len(done_events) == 1

    asyncio.run(_run())


# --- [R25] CellEventLog delivers done even after MAX_EVENTS_PER_CELL rollover -


def test_cell_event_log_delivers_done_after_rollover():
    async def _run():
        log = CellEventLog(cell_id="c-roll", agent_id="test-agent")
        for i in range(MAX_EVENTS_PER_CELL):
            await log.append({"type": "output", "text": str(i)})
        done_ev = await log.append({"type": "done", "status": "ok"})
        assert done_ev["id"] == MAX_EVENTS_PER_CELL + 1

        # Reader resuming right after event #2000 must still see done.
        seen = [ev async for ev in log.stream(start_after_id=MAX_EVENTS_PER_CELL)]
        assert len(seen) == 1
        assert seen[0]["type"] == "done"
        assert seen[0]["id"] == MAX_EVENTS_PER_CELL + 1

    asyncio.run(_run())


# --- [R28] _stores bounded by LRU/TTL, UTF-8 bytes, isolated missing keys ----


def test_codemode_stores_lru_utf8_and_cell_isolation():
    svc = CodemodeService(dispatch_fn=AsyncMock())
    # Missing (chat_id, turn_key) must isolate per cell_id.
    assert svc._store_key("a", None, None, "cell-1") != svc._store_key("a", None, None, "cell-2")

    # UTF-8 byte measurement rejects values > MAX_STORE_VALUE_BYTES even when len(str) is smaller.
    emoji = "😀"  # 1 char, 4 UTF-8 bytes
    oversized = emoji * (codemode.MAX_STORE_VALUE_BYTES // 2)
    svc._apply_store_writes(("a", "t"), json.dumps([["big", oversized]]))
    assert svc._read_store_snapshot(("a", "t")) == {}

    # LRU bound caps number of buckets.
    for i in range(MAX_STORE_BUCKETS + 10):
        svc._apply_store_writes(("a", f"t-{i}"), json.dumps([["k", "v"]]))
    assert len(svc._stores) <= MAX_STORE_BUCKETS
    assert ("a", "t-0") not in svc._stores

    # TTL eviction drops stale entries.
    svc._stores[("a", "stale")] = (time.monotonic() - codemode.MAX_STORE_TTL_SECONDS - 5, {"k": "v"})
    assert svc._read_store_snapshot(("a", "stale")) == {}


# --- ThinkStreamSplitter ignores <think>/</think> inside fenced code blocks --


def test_think_splitter_ignores_tags_in_fenced_code_blocks():
    text = "```html\n<think>literal</think>\n```\n<think>real</think>after"
    # Feed 1 char at a time to stress chunk boundaries.
    sp = ThinkStreamSplitter()
    segs = []
    for ch in text:
        segs.extend(sp.feed(ch))
    segs.extend(sp.flush())

    thinking = "".join(t for k, t in segs if k == "thinking")
    content = "".join(t for k, t in segs if k == "content")
    assert thinking == "real"
    assert "<think>literal</think>" in content
    assert content.endswith("after")
