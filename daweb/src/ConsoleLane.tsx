import { useEffect, useRef, useState } from 'preact/hooks'
import {
  bridge,
  type ConsoleCliResult,
  type ConsoleCompletionItem,
  type KernelExecuteResult,
  type KernelStatus,
} from './bridge.ts'

type ConsoleMode = 'cli' | 'ipython'

type KernelCell = {
  id: string
  code: string
  running: boolean
  output: KernelExecuteResult | null
}

type Props = {
  onUnauthorized: (caught: unknown) => boolean
  onScopeMaybeChanged: () => void
}

function newCell(code = ''): KernelCell {
  return {
    id: `cell-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    code,
    running: false,
    output: null,
  }
}

function applyCompletion(
  line: string,
  cursor: number,
  item: ConsoleCompletionItem,
): { next: string; nextCursor: number } {
  const start = Math.max(0, cursor + item.start_position)
  const next = line.slice(0, start) + item.text + line.slice(cursor)
  return { next, nextCursor: start + item.text.length }
}

export function ConsoleLane({ onUnauthorized, onScopeMaybeChanged }: Props) {
  const [mode, setMode] = useState<ConsoleMode>('cli')

  // Open-terminal CLI REPL state
  const [cliInput, setCliInput] = useState('')
  const [cliBusy, setCliBusy] = useState(false)
  const [cliHistory, setCliHistory] = useState<ConsoleCliResult[]>([])
  const [cliRecall, setCliRecall] = useState<string[]>([])
  const [recallIdx, setRecallIdx] = useState<number>(-1)
  const [completions, setCompletions] = useState<ConsoleCompletionItem[]>([])
  const [compCursor, setCompCursor] = useState<number>(0)
  const cliScrollRef = useRef<HTMLDivElement>(null)
  const cliInputRef = useRef<HTMLInputElement>(null)

  // IPython kernel state
  const [kernel, setKernel] = useState<KernelStatus>({
    running: false,
    pid: null,
    uptime_s: null,
    execution_count: 0,
  })
  const [kernelBusy, setKernelBusy] = useState(false)
  const [kernelError, setKernelError] = useState('')
  const [cells, setCells] = useState<KernelCell[]>(() => [newCell()])

  useEffect(() => {
    cliScrollRef.current?.scrollTo({ top: cliScrollRef.current.scrollHeight })
  }, [cliHistory, completions])

  useEffect(() => {
    if (mode !== 'ipython') return
    void refreshKernelStatus()
  }, [mode])

  async function refreshKernelStatus() {
    try {
      const st = await bridge.kernelStatus()
      setKernel(st)
      setKernelError('')
    } catch (caught) {
      if (onUnauthorized(caught)) return
      setKernelError(caught instanceof Error ? caught.message : 'Unable to reach kernel status.')
    }
  }

  async function triggerTabComplete() {
    const input = cliInputRef.current
    const cursor = input?.selectionStart ?? cliInput.length
    try {
      const res = await bridge.consoleComplete(cliInput, cursor)
      const list = res.completions || []
      if (list.length === 0) {
        setCompletions([])
        return
      }
      if (list.length === 1) {
        const applied = applyCompletion(cliInput, cursor, list[0])
        setCliInput(applied.next)
        setCompletions([])
        requestAnimationFrame(() => {
          cliInputRef.current?.setSelectionRange(applied.nextCursor, applied.nextCursor)
        })
        return
      }
      // Compute longest common prefix across matches for fast terminal feel.
      let prefix = list[0].text
      for (const item of list.slice(1)) {
        let i = 0
        while (i < prefix.length && i < item.text.length && prefix[i] === item.text[i]) i += 1
        prefix = prefix.slice(0, i)
      }
      const start = Math.max(0, cursor + list[0].start_position)
      const typed = cliInput.slice(start, cursor)
      if (prefix.length > typed.length) {
        const next = cliInput.slice(0, start) + prefix + cliInput.slice(cursor)
        const nextPos = start + prefix.length
        setCliInput(next)
        setCompCursor(nextPos)
        requestAnimationFrame(() => {
          cliInputRef.current?.setSelectionRange(nextPos, nextPos)
        })
      } else {
        setCompCursor(cursor)
      }
      setCompletions(list)
    } catch (caught) {
      onUnauthorized(caught)
    }
  }

  function pickCompletion(item: ConsoleCompletionItem) {
    const applied = applyCompletion(cliInput, compCursor, item)
    setCliInput(applied.next)
    setCompletions([])
    requestAnimationFrame(() => {
      cliInputRef.current?.focus()
      cliInputRef.current?.setSelectionRange(applied.nextCursor, applied.nextCursor)
    })
  }

  async function runCli(rawLine = cliInput) {
    const line = rawLine.trim()
    setCompletions([])
    setCliInput('')
    setRecallIdx(-1)
    if (!line || cliBusy) return
    if (line.toLowerCase() === 'clear') {
      setCliHistory([])
      return
    }
    setCliBusy(true)
    setCliRecall((prev) => [line, ...prev.filter((c) => c !== line)].slice(0, 80))
    try {
      const res = await bridge.runConsoleCli(line)
      if (res.stdout === '__CLEAR__') {
        setCliHistory([])
      } else {
        setCliHistory((prev) => [...prev, res])
      }
      if (res.ok && line.toLowerCase().startsWith('scope')) {
        onScopeMaybeChanged()
      }
    } catch (caught) {
      if (onUnauthorized(caught)) return
      setCliHistory((prev) => [
        ...prev,
        {
          ok: false,
          command: line,
          stdout: '',
          stderr: caught instanceof Error ? caught.message : 'CLI request failed.',
          duration_ms: 0,
        },
      ])
    } finally {
      setCliBusy(false)
      requestAnimationFrame(() => cliInputRef.current?.focus())
    }
  }

  async function kernelAction(action: 'start' | 'restart' | 'stop' | 'interrupt') {
    setKernelBusy(true)
    setKernelError('')
    try {
      if (action === 'start') {
        setKernel(await bridge.kernelStart())
      } else if (action === 'restart') {
        setKernel(await bridge.kernelRestart())
      } else if (action === 'stop') {
        setKernel(await bridge.kernelStop())
      } else {
        await bridge.kernelInterrupt()
        await refreshKernelStatus()
      }
    } catch (caught) {
      if (onUnauthorized(caught)) return
      setKernelError(caught instanceof Error ? caught.message : `Kernel ${action} failed.`)
    } finally {
      setKernelBusy(false)
    }
  }

  async function runCell(cellId: string) {
    const target = cells.find((c) => c.id === cellId)
    if (!target || target.running || !target.code.trim()) return
    setKernelError('')
    setCells((prev) =>
      prev.map((c) => (c.id === cellId ? { ...c, running: true } : c)),
    )
    try {
      const out = await bridge.kernelExecute(target.code)
      setCells((prev) =>
        prev.map((c) => (c.id === cellId ? { ...c, running: false, output: out } : c)),
      )
      setKernel((prev) => ({
        ...prev,
        running: true,
        execution_count: out.execution_count,
      }))
    } catch (caught) {
      if (onUnauthorized(caught)) return
      const msg = caught instanceof Error ? caught.message : 'Kernel execution failed.'
      setKernelError(msg)
      setCells((prev) =>
        prev.map((c) =>
          c.id === cellId
            ? {
                ...c,
                running: false,
                output: {
                  ok: false,
                  execution_count: kernel.execution_count,
                  stdout: '',
                  stderr: msg,
                  result: '',
                  error: null,
                  duration_ms: 0,
                },
              }
            : c,
        ),
      )
    }
  }

  function updateCellCode(cellId: string, code: string) {
    setCells((prev) => prev.map((c) => (c.id === cellId ? { ...c, code } : c)))
  }

  function removeCell(cellId: string) {
    setCells((prev) => (prev.length <= 1 ? [newCell()] : prev.filter((c) => c.id !== cellId)))
  }

  return (
    <section class="console-lane pane-inner" aria-label="Operator console lane">
      <div class="pane-toolbar console-toolbar">
        <div class="console-mode-switch" role="tablist" aria-label="Console mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'cli'}
            class={`console-mode-btn ${mode === 'cli' ? 'active' : ''}`}
            onClick={() => setMode('cli')}
          >
            REPL
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'ipython'}
            class={`console-mode-btn ${mode === 'ipython' ? 'active' : ''}`}
            onClick={() => setMode('ipython')}
          >
            IPython
          </button>
        </div>
        <span
          class={`tui-stat-pill ${mode === 'cli' || kernel.running ? 'is-live' : ''}`}
          title={
            mode === 'cli'
              ? 'Operator REPL ready (replkit)'
              : kernel.running
                ? `daharness kernel running (pid ${kernel.pid ?? '?'})`
                : 'Kernel stopped'
          }
        >
          {mode === 'cli' ? 'replkit' : kernel.running ? `pid ${kernel.pid ?? '?'}` : 'stopped'}
        </span>
      </div>

      {mode === 'cli' ? (
        <div
          class="terminal-surface"
          ref={cliScrollRef}
          onClick={() => cliInputRef.current?.focus()}
        >
          <div class="terminal-banner">
            daharness operator repl — type <code>help</code> or press <code>Tab</code> (<code>Ctrl+L</code> clears)
          </div>

          {cliHistory.map((entry, idx) => (
            <div class={`terminal-entry ${entry.ok ? '' : 'is-error'}`} key={`${idx}-${entry.command}`}>
              <div class="terminal-cmd-line">
                <span class="console-prompt">repl&gt;</span> {entry.command}
                <span class="console-dur">{entry.duration_ms.toFixed(0)}ms</span>
              </div>
              {entry.stdout && <pre class="console-out">{entry.stdout}</pre>}
              {entry.stderr && <pre class="console-err">{entry.stderr}</pre>}
            </div>
          ))}

          {completions.length > 0 && (
            <ul class="terminal-completions" aria-label="Completions">
              {completions.map((item) => (
                <li key={item.text}>
                  <button
                    type="button"
                    class="terminal-comp-item"
                    onMouseDown={(event) => {
                      event.preventDefault()
                      pickCompletion(item)
                    }}
                  >
                    <span class="terminal-comp-text">{item.display}</span>
                    {item.meta && <span class="terminal-comp-meta">{item.meta}</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}

          <form
            class="terminal-prompt-row"
            onSubmit={(event) => {
              event.preventDefault()
              void runCli()
            }}
          >
            <span class="console-prompt">repl&gt;</span>
            <input
              ref={cliInputRef}
              class="terminal-input"
              type="text"
              spellcheck={false}
              autoComplete="off"
              aria-label="Operator REPL command"
              disabled={cliBusy}
              value={cliInput}
              onInput={(event) => {
                setCliInput(event.currentTarget.value)
                if (completions.length > 0) setCompletions([])
              }}
              onKeyDown={(event) => {
                if (event.key === 'Tab') {
                  event.preventDefault()
                  void triggerTabComplete()
                } else if (event.key === 'Escape') {
                  setCompletions([])
                } else if (event.key === 'l' && event.ctrlKey) {
                  event.preventDefault()
                  setCliHistory([])
                  setCompletions([])
                } else if (event.key === 'c' && event.ctrlKey) {
                  event.preventDefault()
                  setCliInput('')
                  setCompletions([])
                  setRecallIdx(-1)
                } else if (event.key === 'ArrowUp' && cliRecall.length > 0) {
                  event.preventDefault()
                  setCompletions([])
                  const nextIdx = Math.min(recallIdx + 1, cliRecall.length - 1)
                  setRecallIdx(nextIdx)
                  setCliInput(cliRecall[nextIdx])
                } else if (event.key === 'ArrowDown') {
                  event.preventDefault()
                  setCompletions([])
                  const nextIdx = recallIdx - 1
                  if (nextIdx < 0) {
                    setRecallIdx(-1)
                    setCliInput('')
                  } else {
                    setRecallIdx(nextIdx)
                    setCliInput(cliRecall[nextIdx])
                  }
                }
              }}
            />
            {cliBusy && <span class="terminal-spinner">…</span>}
          </form>
        </div>
      ) : (
        <div class="console-kernel-wrap">
          <div class="kernel-controls">
            <span class="kernel-state">
              {kernel.running ? `daharness · pid ${kernel.pid ?? '?'}` : 'stopped'}
            </span>
            <div class="kernel-btns">
              {!kernel.running ? (
                <button
                  type="button"
                  class="console-chip"
                  disabled={kernelBusy}
                  onClick={() => void kernelAction('start')}
                >
                  {kernelBusy ? 'Starting…' : 'Start'}
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    class="console-chip"
                    disabled={kernelBusy}
                    onClick={() => void kernelAction('interrupt')}
                  >
                    Int
                  </button>
                  <button
                    type="button"
                    class="console-chip"
                    disabled={kernelBusy}
                    onClick={() => void kernelAction('restart')}
                  >
                    Restart
                  </button>
                  <button
                    type="button"
                    class="console-chip console-chip-muted"
                    disabled={kernelBusy}
                    onClick={() => void kernelAction('stop')}
                  >
                    Stop
                  </button>
                </>
              )}
            </div>
          </div>

          {kernelError && <p class="console-err-banner">{kernelError}</p>}

          <div class="kernel-cells">
            {cells.map((cell, idx) => (
              <div class="kernel-cell" key={cell.id}>
                <div class="kernel-cell-head">
                  <span class="kernel-in-label">
                    In [{cell.output?.execution_count ?? idx + 1}]:
                  </span>
                  <div class="kernel-cell-actions">
                    <button
                      type="button"
                      class="console-chip"
                      disabled={cell.running || !cell.code.trim()}
                      onClick={() => void runCell(cell.id)}
                    >
                      {cell.running ? '…' : 'Run'}
                    </button>
                    <button
                      type="button"
                      class="session-delete"
                      title="Delete cell"
                      onClick={() => removeCell(cell.id)}
                    >
                      ×
                    </button>
                  </div>
                </div>
                <textarea
                  class="kernel-cell-input"
                  rows={3}
                  placeholder="scope_status()"
                  value={cell.code}
                  onInput={(event) => updateCellCode(cell.id, event.currentTarget.value)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' && event.shiftKey) {
                      event.preventDefault()
                      void runCell(cell.id)
                    }
                  }}
                />
                {cell.output && (
                  <div class={`kernel-cell-out ${cell.output.ok ? '' : 'is-error'}`}>
                    {cell.output.stdout && <pre class="console-out">{cell.output.stdout}</pre>}
                    {cell.output.result && <pre class="console-res">{cell.output.result}</pre>}
                    {cell.output.stderr && <pre class="console-err">{cell.output.stderr}</pre>}
                    {cell.output.error && (
                      <pre class="console-err">
                        {cell.output.error.traceback.length > 0
                          ? cell.output.error.traceback.join('\n')
                          : `${cell.output.error.ename}: ${cell.output.error.evalue}`}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>

          <button
            type="button"
            class="console-chip add-cell-btn"
            onClick={() => setCells((prev) => [...prev, newCell()])}
          >
            + Add cell (Shift+Enter runs)
          </button>
        </div>
      )}
    </section>
  )
}
