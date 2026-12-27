"""Unit tests for REPL UX fixes: quiet run_tool, lazy payloads, shared completer."""

from __future__ import annotations

import asyncio
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from constants import TransportType
from daharness.models import ToolManifest
from replkit.completer import ToolReplCompleter
from replkit.core import run_tool
from replkit.operator_cli import ENGAGEMENT_SUBCOMMANDS, SCOPE_SUBCOMMANDS
from replkit.wrappers import _get_bg_loop, _make_tool_wrapper, run_sync
from utils.console_lane import get_completions


def _sample_manifest() -> ToolManifest:
    return ToolManifest(
        module_id="auxiliaries.sample.run_sample",
        external_sanitized_description="Sample test tool",
        internal_semantic_capability="Sample test tool",
        internal_semantics="Sample test tool",
        transport=TransportType.BRAIN_DISPATCH,
        implementation_path="auxiliaries/sample.py",
        parameters={"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    )


class TestRunToolVerbosityAndWrapper:
    def _mock_executor(self):
        ex = MagicMock()
        ex.execute_tool = AsyncMock(return_value={"status": "Success", "result": {"ok": 1}})
        return ex

    def test_run_tool_quiet_by_default(self, capsys, monkeypatch):
        monkeypatch.delenv("REPL_VERBOSE", raising=False)
        m = _sample_manifest()
        with patch("replkit.core._make_executor", return_value=self._mock_executor()):
            res = asyncio.run(run_tool(m.module_id, {"target": "127.0.0.1"}, [m]))
        assert res["status"] == "Success"
        assert "[repl]" not in capsys.readouterr().out

    def test_run_tool_verbose_flag_and_env(self, capsys, monkeypatch):
        m = _sample_manifest()
        with patch("replkit.core._make_executor", return_value=self._mock_executor()):
            asyncio.run(run_tool(m.module_id, {"target": "127.0.0.1"}, [m], verbose=True))
        out = capsys.readouterr().out
        assert "[repl] Running auxiliaries.sample.run_sample" in out

        monkeypatch.setenv("REPL_VERBOSE", "1")
        with patch("replkit.core._make_executor", return_value=self._mock_executor()):
            asyncio.run(run_tool(m.module_id, {"target": "127.0.0.1"}, [m]))
        assert "[repl] Running auxiliaries.sample.run_sample" in capsys.readouterr().out

    def test_wrapper_returns_plain_dict_quietly(self, capsys, monkeypatch):
        monkeypatch.delenv("REPL_VERBOSE", raising=False)
        m = _sample_manifest()
        wrapper = _make_tool_wrapper(m, [m])
        with patch("replkit.core._make_executor", return_value=self._mock_executor()):
            res = wrapper(target="127.0.0.1")
        assert type(res) is dict
        assert res["status"] == "Success"
        assert res["result"] == {"ok": 1}
        assert "[repl]" not in capsys.readouterr().out

    def test_wrapper_works_inside_running_loop_and_reuses_bg_loop(self):
        m = _sample_manifest()
        wrapper = _make_tool_wrapper(m, [m])
        seen_loops: list[int] = []

        async def _fake_exec(*args, **kwargs):
            seen_loops.append(id(asyncio.get_running_loop()))
            return {"status": "Success", "result": {"ok": 1}}

        ex = MagicMock()
        ex.execute_tool = AsyncMock(side_effect=_fake_exec)

        async def _caller():
            outer_id = id(asyncio.get_running_loop())
            with patch("replkit.core._make_executor", return_value=ex):
                r1 = wrapper(target="127.0.0.1")
                r2 = wrapper(target="127.0.0.2")
                r3 = await wrapper.aio(target="127.0.0.3")
            return outer_id, r1, r2, r3

        outer_id, r1, r2, r3 = asyncio.run(_caller())
        assert r1["status"] == "Success"
        assert r2["status"] == "Success"
        assert r3["status"] == "Success"
        # Both sync calls share one persistent background loop (distinct from caller loop).
        assert seen_loops[0] == seen_loops[1]
        assert seen_loops[0] != outer_id
        # .aio runs on the caller's running loop.
        assert seen_loops[2] == outer_id

    def test_run_sync_cancels_on_keyboard_interrupt_and_guards_reentry(self):
        async def _noop():
            return 1

        # Re-entering run_sync from inside the background loop raises cleanly instead of deadlocking.
        async def _reenter():
            return run_sync(_noop())

        with pytest.raises(RuntimeError, match="background event loop thread"):
            run_sync(_reenter())

        # KeyboardInterrupt cancels the underlying concurrent.futures.Future.
        mock_fut = MagicMock()
        mock_fut.result.side_effect = KeyboardInterrupt()
        with patch("replkit.wrappers.asyncio.run_coroutine_threadsafe", return_value=mock_fut):
            coro = _noop()
            with pytest.raises(KeyboardInterrupt):
                run_sync(coro)
            coro.close()
        mock_fut.cancel.assert_called_once()
        assert _get_bg_loop().is_running()


class TestLazyPayloadsAndCompleter:
    def test_payloads_init_does_not_eagerly_import_metasploiting(self):
        import payloads

        assert "MetasploitClient" in payloads.__all__
        assert "MetasploitClient" in dir(payloads)
        with pytest.raises(AttributeError):
            getattr(payloads, "nonexistent_export_xyz")
        # Only assert non-eager if metasploiting wasn't already loaded by another test.
        if "payloads.metasploiting" not in sys.modules:
            import payloads.tube  # noqa: F401

            assert "payloads.metasploiting" not in sys.modules

    def test_completer_and_console_lane_share_sources(self):
        assert "engagement" in ToolReplCompleter.COMMANDS
        assert "replkit" not in ToolReplCompleter.COMMANDS

        tier1 = {c["text"] for c in get_completions("")}
        assert {"engagement", "scope", "clear"}.issubset(tier1)
        assert not ({"quit", "exit", "ipython", "replkit"} & tier1)

        assert {c["text"] for c in get_completions("engagement ")} == set(ENGAGEMENT_SUBCOMMANDS)
        assert {c["text"] for c in get_completions("scope ")} == set(SCOPE_SUBCOMMANDS)
