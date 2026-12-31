// Persistent NDJSON-over-stdio supervisor for daharness QuickJS workers.
// Compiles quickjs.wasm once and spawns one isolated worker_thread per cell.

import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = join(HERE, "worker.mjs");

function resolveQuickJsPackageDir() {
  const candidates = [];
  if (process.env.CODEMODE_QUICKJS_PATH) {
    candidates.push(resolve(process.env.CODEMODE_QUICKJS_PATH));
  }
  candidates.push(join(HERE, "node_modules", "quickjs-wasi"));
  candidates.push(
    join(
      homedir(),
      ".pi",
      "profiles",
      "hacking",
      "install",
      "releases",
      "1.12.0",
      "node_modules",
      "quickjs-wasi",
    ),
  );

  for (const dir of candidates) {
    const entry = join(dir, "dist", "index.js");
    const wasm = join(dir, "quickjs.wasm");
    if (existsSync(entry) && existsSync(wasm)) {
      return { dir, entry, wasm };
    }
  }
  throw new Error(
    `quickjs-wasi not found. Set CODEMODE_QUICKJS_PATH or install quickjs-wasi in ${HERE}. Checked: ${candidates.join(", ")}`,
  );
}

const pkg = resolveQuickJsPackageDir();
const wasmBytes = await readFile(pkg.wasm);
const compiledWasm = await WebAssembly.compile(wasmBytes);

/** @type {Map<string, { worker: Worker, interrupt: Int32Array, timer: NodeJS.Timeout | null, finished: boolean }>} */
const active = new Map();

const MAX_EMIT_BYTES = 8 * 1024 * 1024;

function emit(obj) {
  let line = JSON.stringify(obj) + "\n";
  if (Buffer.byteLength(line, "utf8") > MAX_EMIT_BYTES) {
    const cellId = obj && typeof obj.cell_id === "string" ? obj.cell_id : "";
    const msg = `Cell output exceeded ${MAX_EMIT_BYTES} byte transport limit`;
    if (obj && obj.type === "done") {
      line = JSON.stringify({
        type: "done",
        cell_id: cellId,
        ok: false,
        error: JSON.stringify({ name: "OutputLimitError", message: msg }),
      }) + "\n";
    } else {
      line = JSON.stringify({
        type: "output",
        cell_id: cellId,
        kind: obj?.kind === "console" ? "console" : "text",
        level: obj?.level || "warn",
        text: `[truncated: ${msg}]`,
      }) + "\n";
    }
  }
  process.stdout.write(line);
}

function stopCell(cellId, reason, emitCrash = false) {
  const entry = active.get(cellId);
  if (!entry || entry.finished) return;
  entry.finished = true;
  if (entry.timer) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
  Atomics.store(entry.interrupt, 0, 1);
  if (emitCrash) {
    emit({ type: "crash", cell_id: cellId, message: reason, interrupted: true });
  }
  active.delete(cellId);
  // Give the interrupt handler a tiny moment to exit cleanly, then force-kill.
  const killTimer = setTimeout(() => {
    entry.worker.terminate().catch(() => {});
  }, 50);
  killTimer.unref();
  try {
    entry.worker.postMessage({ type: "dispose" });
  } catch {
    entry.worker.terminate().catch(() => {});
  }
}

function startCell(msg) {
  const cellId = String(msg.cell_id);
  if (active.has(cellId)) {
    emit({ type: "crash", cell_id: cellId, message: `Duplicate active cell_id: ${cellId}` });
    return;
  }

  const interruptBuf = new SharedArrayBuffer(4);
  const interrupt = new Int32Array(interruptBuf);

  const worker = new Worker(WORKER_PATH, {
    workerData: {
      quickjsEntry: pkg.entry,
      wasm: compiledWasm,
      interrupt: interruptBuf,
      cellId,
      code: String(msg.code ?? ""),
      tools: Array.isArray(msg.tools) ? msg.tools : [],
      memoryLimitBytes: Number(msg.memory_limit_bytes ?? 0) || 0,
      interruptBudget: Number(msg.interrupt_budget ?? 0) || 0,
      storeSnapshot: msg.store && typeof msg.store === "object" ? msg.store : {},
    },
  });

  const entry = { worker, interrupt, timer: null, finished: false };
  active.set(cellId, entry);

  const timeoutMs = Number(msg.timeout_ms ?? 0) || 0;
  if (timeoutMs > 0) {
    entry.timer = setTimeout(() => {
      stopCell(cellId, `Cell timed out after ${timeoutMs}ms`, true);
    }, timeoutMs);
    entry.timer.unref();
  }

  worker.on("message", (wmsg) => {
    if (entry.finished) return;
    emit(wmsg);
    if (wmsg.type === "done" || wmsg.type === "crash") {
      entry.finished = true;
      if (entry.timer) {
        clearTimeout(entry.timer);
        entry.timer = null;
      }
      active.delete(cellId);
      const killTimer = setTimeout(() => {
        worker.terminate().catch(() => {});
      }, 25);
      killTimer.unref();
    }
  });

  worker.on("error", (err) => {
    if (entry.finished) return;
    entry.finished = true;
    if (entry.timer) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    active.delete(cellId);
    emit({
      type: "crash",
      cell_id: cellId,
      message: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
      interrupted: false,
    });
  });

  worker.on("exit", (exitCode) => {
    if (entry.finished) return;
    entry.finished = true;
    if (entry.timer) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    active.delete(cellId);
    emit({
      type: "crash",
      cell_id: cellId,
      message: `Worker exited unexpectedly (code ${exitCode})`,
      interrupted: Atomics.load(interrupt, 0) !== 0,
    });
  });
}

emit({ type: "ready", engine: "quickjs-wasi", quickjs_dir: pkg.dir });

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch (err) {
    emit({ type: "supervisor_error", message: `Invalid JSON: ${String(err)}` });
    return;
  }

  if (msg.type === "start") {
    startCell(msg);
  } else if (msg.type === "result") {
    const entry = active.get(String(msg.cell_id));
    if (entry && !entry.finished) {
      entry.worker.postMessage({
        type: "result",
        id: msg.id,
        ok: Boolean(msg.ok),
        payload: msg.payload,
        properties: msg.properties,
      });
    }
  } else if (msg.type === "cancel") {
    stopCell(String(msg.cell_id), msg.reason || "Cell cancelled", true);
  } else if (msg.type === "ping") {
    emit({ type: "pong", active: active.size });
  } else if (msg.type === "shutdown") {
    for (const cid of [...active.keys()]) {
      stopCell(cid, "Supervisor shutting down", true);
    }
    process.exit(0);
  }
});

rl.on("close", () => {
  for (const cid of [...active.keys()]) {
    stopCell(cid, "Supervisor stdin closed", false);
  }
  process.exit(0);
});
