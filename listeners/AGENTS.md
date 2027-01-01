# `listeners/` — Brain Sidecar & Listener/Service Tools

Long-running dispatch sidecar and network listener modules. See also
[`README.md`](README.md) and root [`../AGENTS.md`](../AGENTS.md).

## Brain Sidecar (`listeners/thebrain.py`)

Unix domain socket server at the checkout's gitignored `run/brain.sock`
(resolved via `constants.brain_socket_path()`, `$BRAIN_SOCKET` overrides) using
4-byte big-endian length-prefixed framing (`pack_message` / `read_message`).
The socket lives inside the tree so bind-mounted container lanes (e.g., Jupyter
kernel) reach the same socket as the host.

### Startup Sequence

1. Probe for an existing live listener (refuses to start a second Brain).
2. Unlink stale socket if no live listener.
3. `_startup_scan()` — imports modules under `BRAIN_SCAN_DIRS` (default:
   `auxiliaries,listeners,payloads,utils`) and registers `@framework_tool` callables
   in `FunctionRegistry`.
4. Bind the socket (only after scan completes, so tools are callable
   immediately when bootstrap's connect-probe succeeds).

### Event Protocol

Wire format: `event_type|session_id|data`
- `SCAN_TOOLS|sid|path` — scan a directory/file for tools and register them.
- `CALL_TOOL|sid|tool_id|args_json` — execute a registered tool. Args as dict
  -> kwargs, list -> positional, bare string -> single positional.
- Unknown events -> forwarded to C library (`frameit.so`) via `ctypes`.

### Instance Caching & Shutdown

- `FunctionRegistry._instances` caches one instance per class so stateful
  clients (e.g., `MetasploitClient`) preserve handles across calls.
- Signal handlers route `SIGTERM`/`SIGINT` through task cancellation so the
  `finally` block unlinks the socket — **only if the inode still matches** the
  one bound (never clobbers a newer sidecar).

## Listener / Service Tools

- Tools starting a long-running service (TCP listener, etc.) must **not**
  block — `serve_forever()` hangs the dispatcher. Bind the socket, hand serving
  off to a background `asyncio.create_task()`, and return immediately. See
  `listeners/listening.py:listen()` for the pattern.
- `listeners/responder_analog.py` is the reference user of `_NO_LOCAL_TOOL =
  True` (internal job subprocess argparse; decorated `@framework_tool` members
  still register).

## Pitfalls

- **Stale Brain socket**: the kernel does not unlink a socket when its owner
  dies (e.g., `SIGKILL`). Always probe with a real `connect()`, never
  `Path.exists()`. Bootstrap's `_brain_ready()` handles this.
- **Brain timeout = no in-process retry**: if the Brain accepted a call and
  exceeded `BRAIN_DISPATCH_TIMEOUT`, fail without retrying in-process. Check
  sidecar logs (`/tmp/brain.log`, fallback `/tmp/brain-<euid>.log`) first.
- **Circular imports / `sys.path`**: `thebrain.py` is launched directly, which
  puts `listeners/` on `sys.path` instead of the framework root; it inserts
  `_FRAMEWORK_ROOT` at index 0 on import. Keep that in mind when adding imports
  from `thebrain.py` (see also `responder_analog.py`).
- **Startup scan executes module-level code**: `_startup_scan()` imports
  modules (unlike the registry's static AST pass). Keep side effects out of
  scanned modules, or exclude them from `BRAIN_SCAN_DIRS`.
- **`sys.path` collisions**: scanning a bare directory derives module names
  like `nmap` that can collide with installed packages (`python-nmap`).
  `scan_tools()` handles this by checking for `__init__.py` and adjusting the
  import path.
- **C plugins (`listeners/plugins/`)**: always set `ctypes` `argtypes` and
  `restype` explicitly; resolve `.so` paths via `Path(__file__).resolve().parent
  / "plugins" / "name.so"` (never relative to CWD); debug with `gdb` or
  `valgrind` and test Python integration separately.
