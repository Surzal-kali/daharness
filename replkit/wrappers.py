"""Per-tool sync wrappers (with ``.aio`` async escape hatch) for the IPython lane.

The plain ``ipython`` command used to inject a flat ``List[ToolManifest]``
and a single ``quick_run("dotted.tool.id", **kw)`` helper.  Jedi completions
never fired because tool ids are *quoted strings*, not Python symbols — the
completer has nothing to index.  This module builds, per discovered tool, a
callable wrapper that:

  • lives in the IPython namespace under a short, ergonomic alias
    (alias derivation lives in :mod:`replkit.aliases` — single source;
    ``curated_alias_name`` is the shared resolver)
  • carries an ``inspect.Signature`` built from the manifest's JSON-schema
    parameters so IPython shows ``target*``, ``options``, ``port`` with
    type + description tooltips on ``(``<Tab>``
  • has a ``__doc__`` assembled from the manifest's semantic capability +
    per-parameter descriptions so ``tool?`` / ``tool??`` work
  • dispatches through ``run_tool`` (→ executor → transport dispatch →
    scope gate + preflight) — never through raw ``resolve_callable`` — so
    the safety invariants that the REPL's ``run`` command enforces are
    identical inside IPython.

Wrappers are **synchronous** and execute on a single process-wide persistent
daemon asyncio event loop (:func:`run_sync`), so operators call ``nmap(...)``
directly with no ``await`` while stateful async tools keep all tasks/locks
pinned to one loop.  For parallel ``asyncio.gather`` chains, each wrapper
exposes the raw coroutine entrypoint at ``tool.aio(...)``.

``scripts/gen_repl_stubs.py`` consumes ``_build_signature`` /
``_build_docstring`` / ``build_tool_aliases`` from here (via the top-level
shim) verbatim — "reimplementing signature logic there would guarantee
drift".
"""

import asyncio
import inspect
import threading

from daharness.models import ToolManifest

from replkit.aliases import (
    build_tool_aliases,  # noqa: F401 — re-exported for gen_repl_stubs
    curated_alias_name,
)

# Backwards-compat re-exports for the shim: the stub generator and any doc
# references reach ``tool_repl._TOOL_ALIASES`` / ``_derive_alias`` / ...
from replkit.aliases import (  # noqa: F401
    _ALIAS_STRIP_PREFIXES,
    _ALIAS_STRIP_SUFFIXES,
    _derive_alias,
    _TOOL_ALIASES,
)


def _schema_type_to_py(schema_type: str) -> type:
    """Map a JSON-schema type string to a Python type for ``Signature``."""
    if schema_type in ("integer", "int"):
        return int
    if schema_type in ("number", "float"):
        return float
    if schema_type in ("boolean", "bool"):
        return bool
    if schema_type in ("array", "list"):
        return list
    if schema_type in ("object", "dict"):
        return dict
    return str


def _build_signature(manifest: ToolManifest) -> inspect.Signature:
    """Build an ``inspect.Signature`` from the manifest's parameter schema.

    Required parameters become positional-or-keyword with no default;
    optional parameters get ``None`` as a sentinel default.  Each parameter
    carries an ``annotation`` from the schema type, so IPython's tooltip
    shows ``target: str``, ``port: int``, etc.
    """
    if not manifest.parameters:
        return inspect.Signature()
    props = manifest.parameters.get("properties", {})
    required = set(manifest.parameters.get("required", []))
    params: list[inspect.Parameter] = []
    # Required first (so positional order matches declaration), then optional
    ordered = sorted(props.items(), key=lambda kv: (kv[0] not in required, kv[0]))
    for pname, pdef in ordered:
        stype = pdef.get("type", "string") if isinstance(pdef, dict) else "string"
        py_type = _schema_type_to_py(stype)
        default = inspect.Parameter.empty if pname in required else None
        params.append(
            inspect.Parameter(
                pname,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=default,
                annotation=py_type,
            )
        )
    return inspect.Signature(params)


def _build_docstring(manifest: ToolManifest) -> str:
    """Assemble a readable ``__doc__`` from the manifest's semantic capability
    and per-parameter descriptions.

    This is what ``tool?`` prints in IPython — the operator's quick reference.
    """
    lines = [manifest.internal_semantic_capability.strip(), ""]
    lines.append(f"    tool_id:    {manifest.module_id}")
    lines.append(f"    transport:  {manifest.transport.value}")
    lines.append(f"    path:        {manifest.implementation_path}")
    if manifest.tags:
        lines.append(f"    tags:        {', '.join(manifest.tags)}")
    if manifest.parameters:
        props = manifest.parameters.get("properties", {})
        required = set(manifest.parameters.get("required", []))
        if props:
            lines.append("")
            lines.append("    Parameters")
            lines.append("    ----------")
            for pname, pdef in props.items():
                stype = pdef.get("type", "string") if isinstance(pdef, dict) else "string"
                req = "*" if pname in required else " "
                desc = (pdef.get("description", "") if isinstance(pdef, dict) else "")[:80]
                lines.append(f"    {req} {pname} : {stype}  {desc}".rstrip())
    if manifest.next:
        lines.append("")
        lines.append("    Next steps")
        lines.append("    ----------")
        for hint in manifest.next:
            lines.append(f"    → {hint}")
    return "\n".join(lines)


_BG_LOOP: asyncio.AbstractEventLoop | None = None
_BG_THREAD: threading.Thread | None = None
_BG_LOCK = threading.Lock()


def _get_bg_loop() -> asyncio.AbstractEventLoop:
    """Return the process-wide persistent background asyncio event loop.

    A single daemon thread hosts one loop for the lifetime of the process so:
      • sync wrappers never collide with IPython/Jupyter's already-running loop;
      • async ``@framework_tool`` state (locks, sockets, listener/collaborator
        tasks) stays pinned to ONE loop across calls instead of dying when a
        per-call temporary loop closes;
      • ``KeyboardInterrupt`` cancels cleanly during sync cell execution.
    """
    global _BG_LOOP, _BG_THREAD
    with _BG_LOCK:
        if (
            _BG_LOOP is not None
            and not _BG_LOOP.is_closed()
            and _BG_THREAD is not None
            and _BG_THREAD.is_alive()
        ):
            return _BG_LOOP
        loop = asyncio.new_event_loop()
        ready = threading.Event()

        def _runner() -> None:
            asyncio.set_event_loop(loop)
            loop.call_soon(ready.set)
            loop.run_forever()

        thread = threading.Thread(
            target=_runner,
            name="daharness-repl-loop",
            daemon=True,
        )
        thread.start()
        ready.wait()
        _BG_LOOP = loop
        _BG_THREAD = thread
        return loop


def run_sync(coro):
    """Run ``coro`` on the persistent background loop and wait for its result.

    Cancels the scheduled future on ``KeyboardInterrupt`` so aborted calls
    don't keep running silently on the background loop.
    """
    loop = _get_bg_loop()
    if threading.current_thread() is _BG_THREAD:
        coro.close()
        raise RuntimeError(
            "run_sync() cannot be called from the background event loop thread; "
            "await tool.aio(...) instead."
        )
    fut = asyncio.run_coroutine_threadsafe(coro, loop)
    try:
        return fut.result()
    except KeyboardInterrupt:
        fut.cancel()
        raise


def _make_tool_wrapper(manifest: ToolManifest, manifests_list: list[ToolManifest]):
    """Create a sync wrapper (plus ``.aio`` async escape hatch) that dispatches
    a single tool through ``run_tool`` with a real ``Signature`` and ``__doc__``.

    The wrapper accepts ``**kwargs`` at the Python level but advertises its
    signature via ``__signature__`` so IPython/Jedi complete the named
    parameters.  Unknown kwargs are passed straight to ``run_tool``, which
    sends them through preflight validation — bad keys are rejected there,
    not silently dropped.
    """
    from replkit.core import run_tool

    tool_id = manifest.module_id
    sig = _build_signature(manifest)
    doc = _build_docstring(manifest)
    alias = curated_alias_name(tool_id)

    async def _aio_wrapper(**kwargs):
        return await run_tool(tool_id, kwargs, manifests_list)

    def _wrapper(**kwargs):
        return run_sync(run_tool(tool_id, kwargs, manifests_list))

    # Attach the metadata that makes IPython completions + introspection work
    for fn in (_wrapper, _aio_wrapper):
        fn.__name__ = alias
        fn.__qualname__ = alias
        fn.__doc__ = doc
        fn.__signature__ = sig
        fn.__manifest__ = manifest  # type: ignore[attr-defined]
    _aio_wrapper.__name__ = f"{alias}.aio"
    _aio_wrapper.__qualname__ = f"{alias}.aio"
    _wrapper.aio = _aio_wrapper  # type: ignore[attr-defined]
    return _wrapper