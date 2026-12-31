// Runs a single QuickJS VM cell inside a worker thread.
// Uses quickjs-wasi (QuickJS-NG, NO asyncify) with explicit JS Promises for
// async host tool calls, opcode + promise-job interrupt polling, and strict
// per-cell capability scoping.

import { parentPort, workerData } from "node:worker_threads";
import { pathToFileURL } from "node:url";

const {
  quickjsEntry,
  wasm,
  interrupt,
  cellId,
  code,
  tools,
  memoryLimitBytes,
  interruptBudget,
  storeSnapshot,
} = workerData;

const { QuickJS, JSException, MAX_STACK_SIZE } = await import(
  pathToFileURL(quickjsEntry).href
);

const JOBS_PER_POLL = 50;
const interruptView = new Int32Array(interrupt);
let pollCount = 0;

function shouldInterrupt() {
  if (Atomics.load(interruptView, 0) !== 0) return true;
  if (interruptBudget > 0 && ++pollCount >= interruptBudget) return true;
  return false;
}

function discardOutput(memory) {
  return {
    fd_write(_fd, iovsPtr, iovsLen, nwrittenPtr) {
      const view = new DataView(memory.buffer);
      let written = 0;
      for (let i = 0; i < iovsLen; i++) {
        written += view.getUint32(iovsPtr + i * 8 + 4, true);
      }
      view.setUint32(nwrittenPtr, written, true);
      return 0;
    },
  };
}

function describeException(error) {
  const head = error.message ? `${error.name}: ${error.message}` : error.name;
  const stack = error.stack?.trimEnd();
  return JSON.stringify({
    name: error.name || "Error",
    message: error.message || String(error),
    stack: stack ? `${head}\n${stack}` : head,
  });
}

// Lightweight prelude executed inside QuickJS. Receives ONLY primitive bridge
// calls — zero Node/FS/network/timer handles ever enter the VM.
const PRELUDE_SOURCE = `
(function(bridge, toolListJson, storeJson) {
  "use strict";
  const toolList = JSON.parse(toolListJson);
  const storeData = new Map(Object.entries(JSON.parse(storeJson || "{}")));
  const pendingWrites = new Map();
  const pending = new Map();
  let nextId = 1;
  let finished = false;
  let exited = false;

  const MAX_STORE_VALUE_BYTES = 262144;
  const MAX_STORE_TOTAL_BYTES = 1048576;

  function serializeValue(val) {
    if (val === undefined) return undefined;
    if (typeof val === "string") return val;
    try {
      return JSON.stringify(val);
    } catch (err) {
      return String(val);
    }
  }

  function finishOk(value) {
    if (finished) return;
    finished = true;
    const writes = [];
    for (const [k, v] of pendingWrites.entries()) {
      writes.push(v === undefined ? [k] : [k, v]);
    }
    bridge("done", true, value === undefined ? undefined : serializeValue(value), JSON.stringify(writes));
  }

  function finishErr(err) {
    if (finished) return;
    finished = true;
    let payload;
    if (err && typeof err === "object") {
      const out = {
        name: typeof err.name === "string" ? err.name : "Error",
        message: typeof err.message === "string" ? err.message : String(err),
        stack: typeof err.stack === "string" ? err.stack : undefined,
      };
      for (const k of [
        "error_type", "status", "disabled", "matched_prefix", "remediation",
        "scope", "call_class", "used", "limit", "remaining", "directive",
        "phase", "tool_id", "tool_name", "raw"
      ]) {
        if (err[k] !== undefined) out[k] = err[k];
      }
      payload = JSON.stringify(out);
    } else {
      payload = JSON.stringify({ name: "Error", message: String(err) });
    }
    bridge("done", false, payload);
  }

  function callTool(name, args) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      let argsJson;
      try {
        argsJson = args === undefined ? "{}" : JSON.stringify(args);
      } catch (e) {
        pending.delete(id);
        reject(new TypeError("Tool arguments must be JSON-serializable: " + String(e)));
        return;
      }
      bridge("call", id, name, argsJson);
    });
  }

  const TOOL_ALIASES = {
    search: "tools_search",
    execute: "tools_execute",
    scratch: "scratch_search",
    recall: "memory_recall",
    remember: "memory_remember",
    namespaces: "memory_list_namespaces",
  };
  const allowedNames = new Set();
  const toolsObj = Object.create(null);
  const allTools = [];
  for (const t of toolList) {
    const fnName = t.name;
    allowedNames.add(fnName);
    Object.defineProperty(toolsObj, fnName, {
      enumerable: true,
      configurable: false,
      writable: false,
      value: (args) => callTool(fnName, args),
    });
    allTools.push(Object.freeze({ name: t.name, description: t.description || "" }));
  }
  // Attach short aliases ONLY for canonical tools permitted in this cell's scope_mode.
  // Calls still emit the canonical name so host policy/logs stay uniform.
  for (const [alias, canonical] of Object.entries(TOOL_ALIASES)) {
    if (!allowedNames.has(canonical) || Object.prototype.hasOwnProperty.call(toolsObj, alias)) continue;
    Object.defineProperty(toolsObj, alias, {
      enumerable: false,
      configurable: false,
      writable: false,
      value: (args) => callTool(canonical, args),
    });
  }

  function makeConsoleFn(level) {
    return function(...args) {
      const line = args.map((a) => {
        if (typeof a === "string") return a;
        try { return JSON.stringify(a); } catch { return String(a); }
      }).join(" ");
      bridge("output", "console", level, line);
    };
  }

  globalThis.tools = Object.freeze(toolsObj);
  globalThis.ALL_TOOLS = Object.freeze(allTools);
  globalThis.text = (value) => {
    bridge("output", "text", serializeValue(value) ?? "undefined");
  };
  globalThis.console = Object.freeze({
    log: makeConsoleFn("log"),
    info: makeConsoleFn("info"),
    warn: makeConsoleFn("warn"),
    error: makeConsoleFn("error"),
    debug: makeConsoleFn("debug"),
  });
  globalThis.exit = () => {
    exited = true;
    finishOk(undefined);
  };
  globalThis.load = (key) => {
    if (typeof key !== "string" || !key) throw new TypeError("load(key) requires a non-empty string key");
    const raw = storeData.get(key);
    if (raw === undefined) return undefined;
    return JSON.parse(raw);
  };
  globalThis.store = (key, value) => {
    if (typeof key !== "string" || !key) throw new TypeError("store(key, value) requires a non-empty string key");
    if (value === undefined) {
      storeData.delete(key);
      pendingWrites.set(key, undefined);
      return;
    }
    const encoded = JSON.stringify(value);
    if (encoded === undefined) {
      storeData.delete(key);
      pendingWrites.set(key, undefined);
      return;
    }
    if (encoded.length > MAX_STORE_VALUE_BYTES) {
      throw new RangeError("store value exceeds max size (" + MAX_STORE_VALUE_BYTES + " chars)");
    }
    let total = encoded.length;
    for (const [k, v] of storeData.entries()) {
      if (k !== key) total += v.length;
    }
    if (total > MAX_STORE_TOTAL_BYTES) {
      throw new RangeError("store total exceeds max size (" + MAX_STORE_TOTAL_BYTES + " chars)");
    }
    storeData.set(key, encoded);
    pendingWrites.set(key, encoded);
  };

  return {
    settle(id, ok, payloadJson, propsJson) {
      const entry = pending.get(id);
      if (!entry) return;
      pending.delete(id);
      if (ok) {
        const val = payloadJson === undefined ? undefined : JSON.parse(payloadJson);
        entry.resolve(val);
        return;
      }
      const err = new Error(payloadJson || "Tool call failed");
      if (propsJson !== undefined) {
        try {
          const props = JSON.parse(propsJson);
          if (props && typeof props === "object") {
            for (const [k, v] of Object.entries(props)) {
              err[k] = v;
            }
            if (typeof props.name === "string" && props.name) {
              err.name = props.name;
            } else if (typeof props.error_type === "string" && props.error_type) {
              err.name = props.error_type;
            }
          }
        } catch {
          // Keep plain Error message verbatim if props JSON could not be parsed.
        }
      }
      entry.reject(err);
    },
    run(fn) {
      Promise.resolve()
        .then(() => fn())
        .then(
          (val) => { if (!exited) finishOk(val); },
          (err) => { if (!exited) finishErr(err); },
        );
    },
    stalled() {
      if (!finished && pending.size === 0) {
        finishErr(new Error("Script stalled: pending promise cannot resolve (no active tool calls)"));
      }
    },
  };
})
`;

const MAX_MSG_STR_BYTES = 4 * 1024 * 1024;

function capText(value, maxBytes = MAX_MSG_STR_BYTES) {
  const s = typeof value === "string" ? value : String(value ?? "");
  if (Buffer.byteLength(s, "utf8") <= maxBytes) return s;
  const suffix = "\n...[truncated: exceeded message byte limit]";
  const budget = Math.max(0, maxBytes - Buffer.byteLength(suffix, "utf8"));
  // Slice conservatively by char then trim until UTF-8 byte length fits.
  let out = s.slice(0, budget);
  while (out.length > 0 && Buffer.byteLength(out, "utf8") > budget) {
    out = out.slice(0, Math.floor(out.length * 0.9));
  }
  return out + suffix;
}

function post(msg) {
  parentPort.postMessage({ ...msg, cell_id: cellId });
}

let vm;
let api;
let settle;
let stalled;
let exportsObj;
let disposed = false;

function cleanup() {
  if (disposed) return;
  disposed = true;
  if (vm) {
    try { vm.dispose(); } catch { /* VM may already be dead after trap */ }
  }
}

function drain() {
  let jobs = 0;
  while (exportsObj.qjs_is_job_pending()) {
    if (exportsObj.qjs_execute_pending_job() < 0) {
      throw new Error("Execution interrupted");
    }
    if (++jobs % JOBS_PER_POLL === 0 && shouldInterrupt()) {
      throw new Error("Execution interrupted");
    }
  }
  vm.callFunction(stalled, api).dispose();
}

parentPort.on("message", (msg) => {
  if (disposed) return;
  if (msg?.type === "result") {
    try {
      vm.withScope(() => {
        vm.callFunction(
          settle,
          api,
          vm.newNumber(msg.id),
          msg.ok ? vm.true : vm.false,
          msg.payload === undefined ? vm.undefined : vm.newString(msg.payload),
          msg.properties === undefined ? vm.undefined : vm.newString(msg.properties),
        );
      });
      drain();
    } catch (error) {
      const interrupted = shouldInterrupt();
      post({
        type: "crash",
        message: interrupted
          ? "Execution interrupted"
          : (error instanceof Error ? `${error.name}: ${error.message}` : String(error)),
        interrupted,
      });
      cleanup();
      process.exit(0);
    }
  } else if (msg?.type === "dispose") {
    cleanup();
    process.exit(0);
  }
});

try {
  vm = await QuickJS.create({
    wasm,
    memoryLimit: memoryLimitBytes > 0 ? memoryLimitBytes : undefined,
    maxStackSize: MAX_STACK_SIZE,
    interruptHandler: shouldInterrupt,
    wasi: discardOutput,
  });
  exportsObj = vm._getExports();

  const bridge = vm.newFunction("bridge", (kind, a, b, c) => {
    const k = kind.toString();
    if (k === "call") {
      post({
        type: "call",
        id: a.toNumber(),
        name: b.toString(),
        args: c === undefined || c.isUndefined ? "{}" : c.toString(),
      });
    } else if (k === "output") {
      const outKind = a.toString();
      if (outKind === "console") {
        post({ type: "output", kind: "console", level: b.toString(), text: capText(c.toString()) });
      } else {
        post({ type: "output", kind: "text", text: capText(b.toString()) });
      }
    } else if (k === "done") {
      if (a.toBoolean()) {
        post({
          type: "done",
          ok: true,
          value: b === undefined || b.isUndefined ? undefined : capText(b.toString()),
          writes: c === undefined || c.isUndefined ? "[]" : c.toString(),
        });
      } else {
        post({
          type: "done",
          ok: false,
          error: b === undefined || b.isUndefined ? "{}" : capText(b.toString()),
        });
      }
    }
    return vm.undefined;
  });

  api = vm.withScope((scope) =>
    scope.escape(
      vm.callFunction(
        vm.evalCode(PRELUDE_SOURCE, "codemode-prelude.js"),
        vm.undefined,
        bridge,
        vm.newString(JSON.stringify(tools || [])),
        vm.newString(JSON.stringify(storeSnapshot || {})),
      ),
    ),
  );
  settle = api.getProp("settle");
  const run = api.getProp("run");
  stalled = api.getProp("stalled");

  let fn;
  try {
    // Share line 1 with user code so line numbers match script source.
    fn = vm.evalCode(`(async () => {"use strict";${code}\n})`, "codemode.js");
  } catch (error) {
    if (error instanceof JSException) {
      post({ type: "done", ok: false, error: describeException(error) });
      cleanup();
      process.exit(0);
    }
    throw error;
  }

  vm.callFunction(run, api, fn).dispose();
  fn.dispose();
  drain();
} catch (error) {
  const interrupted = shouldInterrupt();
  post({
    type: "crash",
    message: interrupted
      ? "Execution interrupted"
      : (error instanceof Error ? `${error.name}: ${error.message}` : String(error)),
    interrupted,
  });
  cleanup();
  process.exit(0);
}
