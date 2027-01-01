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


class TestReplBugFixes:
    def test_parse_flag_args_rejects_bad_or_non_dict_json(self):
        from replkit.core import parse_flag_args

        with pytest.raises(ValueError, match="requires a JSON object"):
            parse_flag_args(["--json"])
        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_flag_args(["--json", "{bad"])
        with pytest.raises(ValueError, match="must be a JSON object"):
            parse_flag_args(["--json", "[1, 2]"])
        assert parse_flag_args(["--json", '{"target": "127.0.0.1"}']) == {"target": "127.0.0.1"}

    def test_oneshot_run_aborts_on_bad_json(self, capsys):
        from replkit.commands import oneshot_run

        m = _sample_manifest()
        with (
            patch("replkit.commands.discover_tools", return_value=[m]),
            patch("replkit.commands.run_tool", new_callable=AsyncMock) as mock_run,
        ):
            rc = asyncio.run(oneshot_run(m.module_id, ["--json", "{bad"]))
        assert rc == 1
        mock_run.assert_not_called()
        assert "Argument error" in capsys.readouterr().out

    def test_scope_search_does_not_split_or_inject_flags(self):
        from replkit.namespace import build_ipython_namespace

        ns = build_ipython_namespace([_sample_manifest()])
        with patch("auxiliaries.program_scope.search_programs", return_value={"rows": []}) as mock_search:
            ns["scope_search"]("foo'bar --refresh", handle="a b", assets=True, limit=5)
        mock_search.assert_called_once_with(
            query="foo'bar --refresh",
            platform="all",
            limit=5,
            with_assets=True,
            handle="a b",
            refresh=False,
        )

    def test_brain_socket_alive_uses_connect_not_exists(self, tmp_path):
        import socket
        import replkit.ipython_ui as ui

        ui._brain_probe_cache = ("", 0.0, False)
        stale = tmp_path / "stale.sock"
        stale.write_text("")
        assert ui._brain_socket_alive(str(stale), ttl_s=0.0) is False

        live = tmp_path / "live.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(live))
        srv.listen(1)
        try:
            assert ui._brain_socket_alive(str(live), ttl_s=60.0) is True
            # Cached hit while within TTL even after closing.
            srv.close()
            assert ui._brain_socket_alive(str(live), ttl_s=60.0) is True
            assert ui._brain_socket_alive(str(live), ttl_s=0.0) is False
        finally:
            srv.close()

    def test_bottom_toolbar_logs_instead_of_printing(self, capsys):
        pytest.importorskip("prompt_toolkit")
        import replkit.ipython_ui as ui

        shell = MagicMock()
        shell.pt_app.app.current_buffer.document.cursor_position_row = 0
        shell.pt_app.app.current_buffer.document.cursor_position_col = 0
        shell.pt_app.app.current_buffer.text = "x = 1"
        shell.user_ns = {}

        with (
            patch.object(ui, "_cell_local_vars", side_effect=RuntimeError("boom")),
            patch.object(ui, "_user_globals", side_effect=RuntimeError("boom")),
            patch.object(ui, "_brain_socket_alive", side_effect=RuntimeError("boom")),
            patch("utils.scope_gate.is_armed", side_effect=RuntimeError("boom")),
        ):
            ui._bottom_toolbar(shell)
        assert capsys.readouterr().out == ""

    def test_f3_binding_uses_workspace_root(self, monkeypatch, tmp_path):
        pytest.importorskip("prompt_toolkit")
        import replkit.ipython_ui as ui

        monkeypatch.setattr(ui, "_IPYTHON_NVIM_ESCAPE", True)
        monkeypatch.setattr(ui, "_IPYTHON_EDITOR", "nvim")
        monkeypatch.setattr(ui, "resolve_workspace_root", lambda: tmp_path)

        shell = MagicMock()
        shell.pt_app.key_bindings = None
        ui._install_toolbar_and_keybindings(shell)

        f3_binding = next(b for b in shell.pt_app.key_bindings.bindings if b.keys == ("f3",))
        calls = []

        async def _fake_run_in_terminal(fn, in_executor=False):
            fn()

        with (
            patch("prompt_toolkit.application.run_in_terminal.run_in_terminal", side_effect=_fake_run_in_terminal),
            patch("subprocess.call", side_effect=lambda argv: calls.append(argv) or 0),
        ):
            asyncio.run(f3_binding.handler(MagicMock()))
        assert calls == [["nvim", str(tmp_path)]]

    def test_brain_call_handles_mid_call_oserror(self):
        import replkit.brain_lane as bl

        writer = MagicMock()
        writer.drain = AsyncMock(side_effect=BrokenPipeError("gone"))
        reader = MagicMock()
        with (
            patch("replkit.brain_lane.brain_socket_path", return_value="/tmp/fake.sock"),
            patch("asyncio.open_unix_connection", new_callable=AsyncMock, return_value=(reader, writer)),
        ):
            res = asyncio.run(bl._brain_call("auxiliaries.sample.run_sample", {}))
        assert res["status"] == "Failed"
        assert "BrokenPipeError" in res["error"]
        writer.close.assert_called_once()

    def test_scope_search_invalid_limit_prints_error(self, capsys):
        from replkit.operator_cli import _scope_command

        _scope_command("search acme --limit abc")
        assert "Invalid --limit value" in capsys.readouterr().out
        _scope_command("search acme --limit=xyz")
        assert "Invalid --limit value" in capsys.readouterr().out

    def test_envelope_helpers(self):
        from replkit.envelope import find, grep, keys, pluck

        env = {"status": "Success", "result": {"hosts": [{"ip": "10.0.0.1", "port": 80, "note": "admin panel"}]}}
        assert pluck(env, "ip") == ["10.0.0.1"]
        assert find(env, "port", value="80")[0]["path"] == "result.hosts[0].port"
        assert any("admin panel" in line for _, line in grep(env, "admin"))
        assert keys(env) == ["hosts", "ip", "note", "port"]

    def test_aliases_collision_and_safe_args_clean(self):
        from replkit.aliases import build_tool_aliases, _TOOL_ALIASES
        from replkit.core import discover_tools
        from replkit.safe_args import SAFE_ARGS

        m1 = _sample_manifest()
        m2 = _sample_manifest()
        m2.module_id = "payloads.sample.run_sample"
        aliases = build_tool_aliases([m1, m2])
        assert set(aliases.keys()) == {"sample", "payloads_sample"}

        live_ids = {m.module_id for m in discover_tools()}
        assert not (set(SAFE_ARGS) - live_ids), f"stale SAFE_ARGS: {sorted(set(SAFE_ARGS) - live_ids)}"
        stale_aliases = {k for k in _TOOL_ALIASES if k not in live_ids and not k.startswith("payloads.metasploiting.")}
        assert not stale_aliases, f"stale _TOOL_ALIASES: {sorted(stale_aliases)}"
