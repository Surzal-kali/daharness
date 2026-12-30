import { useEffect, useRef, useState } from 'preact/hooks'
import {
  bridge,
  BridgeError,
  type CodemodeCellEvent,
  type CodemodeScopeMode,
  type CodemodeStats,
} from '../bridge.ts'

export type ToolFeedItem = {
  id: string
  kind: 'codemode' | 'tool'
  name: string
  status: 'running' | 'ok' | 'error'
  arguments?: unknown
  result?: unknown
  wallMs?: number | null
  toolCalls?: number
  truncated?: boolean
  cellId?: string
  code?: string
  scopeMode?: CodemodeScopeMode
  origin?: 'model' | 'operator'
  liveEvents?: CodemodeCellEvent[]
  lastEventId?: number
  untrusted?: boolean
}

type Props = {
  items: ToolFeedItem[]
  highlightedId: string | null
  stats: CodemodeStats | null
  activeSessionId: string | null
  operatorUnlocked: boolean
  onOpenSettings: () => void
  onUnauthorized: (caught: unknown) => boolean
  onUpsertItem: (item: ToolFeedItem) => void
  onAppendCellEvent: (cellId: string, event: CodemodeCellEvent, lastId: number) => void
  onStatsRefresh: () => void
}

function pretty(value: unknown): string {
  if (typeof value === 'string') {
    try {
      return JSON.stringify(JSON.parse(value), null, 2)
    } catch {
      return value
    }
  }
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

export function ToolsQuickJSPane({
  items,
  highlightedId,
  stats,
  activeSessionId,
  operatorUnlocked,
  onOpenSettings,
  onUnauthorized,
  onUpsertItem,
  onAppendCellEvent,
  onStatsRefresh,
}: Props) {
  const [showComposer, setShowComposer] = useState(false)
  const [draftCode, setDraftCode] = useState(
    "// QuickJS cell (async/await)\nconst res = await tools.search({ intent: 'http probe', top_k: 3 });\ntext(JSON.stringify(res, null, 2));",
  )
  const [draftScope, setDraftScope] = useState<CodemodeScopeMode>('scratch-only')
  const [runningOpCell, setRunningOpCell] = useState(false)
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})
  const [filterKind, setFilterKind] = useState<'all' | 'codemode' | 'tool'>('all')
  const scrollRef = useRef<HTMLDivElement>(null)
  const streamControllersRef = useRef<Map<string, AbortController>>(new Map())
  const streamRetryRef = useRef<Map<string, { attempts: number; nextAt: number; stopped?: boolean }>>(
    new Map(),
  )
  const [retryTick, setRetryTick] = useState(0)

  useEffect(() => {
    if (!highlightedId) return
    setExpandedIds((prev) => ({ ...prev, [highlightedId]: true }))
    const el = scrollRef.current?.querySelector(`[data-tool-id="${CSS.escape(highlightedId)}"]`)
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }, [highlightedId])

  // Abort all active passive SSE readers when the pane unmounts.
  useEffect(() => {
    return () => {
      for (const ac of streamControllersRef.current.values()) {
        ac.abort()
      }
      streamControllersRef.current.clear()
    }
  }, [])

  // Attach passive SSE event streams for any running codemode cell (supports
  // reload recovery via Last-Event-ID without ever re-executing scripts).
  // Aborts streams when a cell stops running or leaves the active session, and
  // backs off up to 3 attempts on transient disconnects.
  useEffect(() => {
    const runningCellIds = new Set<string>()
    let earliestRetryDelayMs: number | null = null
    const now = Date.now()

    for (const item of items) {
      if (item.kind !== 'codemode' || !item.cellId || item.status !== 'running') continue
      const cellId = item.cellId
      runningCellIds.add(cellId)
      if (streamControllersRef.current.has(cellId)) continue

      const retryState = streamRetryRef.current.get(cellId)
      if (retryState?.stopped) continue
      if (retryState && retryState.nextAt > now) {
        const waitMs = retryState.nextAt - now
        if (earliestRetryDelayMs === null || waitMs < earliestRetryDelayMs) {
          earliestRetryDelayMs = waitMs
        }
        continue
      }

      const ac = new AbortController()
      streamControllersRef.current.set(cellId, ac)
      const startId = item.lastEventId ?? 0
      void bridge
        .streamCodemodeEvents(
          cellId,
          (ev) => {
            if (ac.signal.aborted) return
            onAppendCellEvent(cellId, ev, typeof ev.id === 'number' ? ev.id : startId)
          },
          { lastEventId: startId > 0 ? startId : undefined, signal: ac.signal },
        )
        .then(() => {
          streamRetryRef.current.delete(cellId)
        })
        .catch((caught) => {
          if (ac.signal.aborted) return
          if (onUnauthorized(caught)) {
            streamRetryRef.current.set(cellId, { attempts: 3, nextAt: 0, stopped: true })
            return
          }
          if (
            caught instanceof BridgeError &&
            (caught.status === 401 || caught.status === 403 || caught.status === 404)
          ) {
            streamRetryRef.current.set(cellId, { attempts: 3, nextAt: 0, stopped: true })
            return
          }
          const prevAttempts = streamRetryRef.current.get(cellId)?.attempts ?? 0
          const nextAttempts = prevAttempts + 1
          if (nextAttempts >= 3) {
            streamRetryRef.current.set(cellId, { attempts: nextAttempts, nextAt: 0, stopped: true })
            return
          }
          const backoffMs = 1000 * 2 ** (nextAttempts - 1)
          streamRetryRef.current.set(cellId, {
            attempts: nextAttempts,
            nextAt: Date.now() + backoffMs,
          })
          setRetryTick((n) => n + 1)
        })
        .finally(() => {
          if (streamControllersRef.current.get(cellId) === ac) {
            streamControllersRef.current.delete(cellId)
          }
        })
    }

    // Abort streams for cells that finished or belong to a previous session.
    for (const [cellId, ac] of streamControllersRef.current.entries()) {
      if (!runningCellIds.has(cellId)) {
        ac.abort()
        streamControllersRef.current.delete(cellId)
        streamRetryRef.current.delete(cellId)
      }
    }
    for (const cellId of streamRetryRef.current.keys()) {
      if (!runningCellIds.has(cellId)) {
        streamRetryRef.current.delete(cellId)
      }
    }

    if (earliestRetryDelayMs !== null) {
      const timer = window.setTimeout(() => setRetryTick((n) => n + 1), earliestRetryDelayMs)
      return () => window.clearTimeout(timer)
    }
  }, [items, retryTick, onAppendCellEvent, onUnauthorized])

  async function runOperatorCell() {
    if (!operatorUnlocked) return
    const code = draftCode.trim()
    if (!code || runningOpCell) return
    const cellId = `cell-op-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
    setRunningOpCell(true)
    const initial: ToolFeedItem = {
      id: cellId,
      kind: 'codemode',
      name: 'quickjs',
      status: 'running',
      cellId,
      code,
      scopeMode: draftScope,
      origin: 'operator',
      liveEvents: [],
      lastEventId: 0,
      untrusted: true,
    }
    setExpandedIds((prev) => ({ ...prev, [cellId]: true }))
    onUpsertItem(initial)

    try {
      const res = await bridge.executeCodemode({
        code,
        cell_id: cellId,
        chat_id: activeSessionId || undefined,
        scope_mode: draftScope,
      })
      onUpsertItem({
        ...initial,
        status: res.status === 'ok' ? 'ok' : 'error',
        result: res,
        wallMs: res.wall_ms,
        toolCalls: res.tool_calls,
        truncated: res.truncated,
      })
      onStatsRefresh()
    } catch (caught) {
      if (onUnauthorized(caught)) return
      onUpsertItem({
        ...initial,
        status: 'error',
        result: { error: caught instanceof Error ? caught.message : 'QuickJS execution failed.' },
      })
    } finally {
      setRunningOpCell(false)
    }
  }

  async function cancelCell(cellId: string) {
    try {
      await bridge.cancelCodemodeCell(cellId)
      onStatsRefresh()
    } catch (caught) {
      onUnauthorized(caught)
    }
  }

  function forkToComposer(item: ToolFeedItem) {
    if (!operatorUnlocked) return
    setDraftCode(item.code || '')
    setDraftScope(item.scopeMode || 'scratch-only')
    setShowComposer(true)
  }

  const visible = items.filter((item) => {
    if (filterKind === 'all') return true
    return item.kind === filterKind
  })

  return (
    <div class="pane-inner tools-pane">
      <div class="pane-toolbar">
        <div class="tui-btn-group" role="tablist" aria-label="Tool feed filter">
          <button
            type="button"
            class={`tui-chip ${filterKind === 'all' ? 'active' : ''}`}
            onClick={() => setFilterKind('all')}
          >
            all ({items.length})
          </button>
          <button
            type="button"
            class={`tui-chip ${filterKind === 'codemode' ? 'active' : ''}`}
            onClick={() => setFilterKind('codemode')}
          >
            quickjs
          </button>
          <button
            type="button"
            class={`tui-chip ${filterKind === 'tool' ? 'active' : ''}`}
            onClick={() => setFilterKind('tool')}
          >
            meta
          </button>
        </div>

        <div class="pane-toolbar-right">
          {stats && (
            <span class="tui-stat-pill" title="QuickJS worker pool">
              {stats.active_cells}/{stats.max_workers}
              {stats.queued_cells > 0 ? ` +${stats.queued_cells}q` : ''}
            </span>
          )}
          <button
            type="button"
            class={`tui-chip ${showComposer ? 'active' : ''}`}
            disabled={!operatorUnlocked}
            title={
              operatorUnlocked
                ? 'Open custom QuickJS cell editor'
                : 'Unlock operator session in Cfg to run custom QuickJS cells'
            }
            onClick={() => setShowComposer((v) => !v)}
          >
            {!operatorUnlocked ? 'js locked' : showComposer ? '− js' : '+ js cell'}
          </button>
        </div>
      </div>

      {!operatorUnlocked && (
        <div class="qjs-composer">
          <p class="tui-muted">
            Custom QuickJS execution is locked. Unlock <code>OPERATOR_API_KEY</code> in{' '}
            <button type="button" class="tui-chip" onClick={onOpenSettings}>
              Cfg
            </button>{' '}
            to run or fork cells.
          </p>
        </div>
      )}

      {operatorUnlocked && showComposer && (
        <div class="qjs-composer">
          <div class="qjs-composer-head">
            <select
              class="tui-select"
              value={draftScope}
              aria-label="QuickJS capability scope"
              onChange={(e) => setDraftScope(e.currentTarget.value as CodemodeScopeMode)}
            >
              <option value="pure">pure (0 tools)</option>
              <option value="scratch-only">scratch-only</option>
              <option value="target-touching">target-touching</option>
            </select>
            <span class="tui-muted">Ctrl+Enter runs</span>
            <button
              type="button"
              class="tui-chip active"
              disabled={runningOpCell || !draftCode.trim()}
              onClick={() => void runOperatorCell()}
            >
              {runningOpCell ? 'running…' : 'run ▶'}
            </button>
          </div>
          <textarea
            class="qjs-editor"
            rows={5}
            spellcheck={false}
            value={draftCode}
            onInput={(e) => setDraftCode(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                e.preventDefault()
                void runOperatorCell()
              }
            }}
          />
        </div>
      )}

      <div class="pane-scroll" ref={scrollRef}>
        {visible.length === 0 ? (
          <div class="tui-empty">
            <p>no tool or quickjs calls in this session.</p>
            <p class="tui-muted">
              model-authored <code>quickjs</code> cells stream live here (with cancel &amp; fork).
              use <code>+ js cell</code> to run your own sandboxed script.
            </p>
          </div>
        ) : (
          <div class="tool-feed-list">
            {visible.map((item) => {
              const isOpen =
                expandedIds[item.id] ?? (item.status === 'running' || item.kind === 'codemode')
              const isHighlighted = highlightedId === item.id || highlightedId === item.cellId
              return (
                <article
                  key={item.id}
                  data-tool-id={item.id}
                  class={`qjs-card ${item.status === 'error' ? 'is-error' : ''} ${item.status === 'running' ? 'is-running' : ''} ${isHighlighted ? 'is-highlighted' : ''}`}
                >
                  <div class="qjs-card-head">
                    <button
                      type="button"
                      class="think-toggle"
                      onClick={() =>
                        setExpandedIds((prev) => ({ ...prev, [item.id]: !isOpen }))
                      }
                    >
                      <span>{isOpen ? '▾' : '▸'}</span>
                      <span class={`qjs-status-dot ${item.status}`} />
                      <code class="qjs-name">
                        {item.kind === 'codemode'
                          ? `quickjs${item.cellId ? `:${item.cellId.slice(-6)}` : ''}`
                          : item.name}
                      </code>
                    </button>
                    <div class="qjs-badges">
                      {item.origin && <span class="tui-mini-badge">{item.origin}</span>}
                      {item.scopeMode && <span class="tui-mini-badge">{item.scopeMode}</span>}
                      {typeof item.toolCalls === 'number' && item.toolCalls > 0 && (
                        <span class="tui-mini-badge">{item.toolCalls} calls</span>
                      )}
                      {typeof item.wallMs === 'number' && (
                        <span class="tui-mini-badge">{item.wallMs.toFixed(0)}ms</span>
                      )}
                      {item.untrusted && (
                        <span class="provenance-badge" title="Target output is untrusted data">
                          DATA
                        </span>
                      )}
                      {item.status === 'running' && item.cellId && (
                        <button
                          type="button"
                          class="tui-chip danger"
                          onClick={() => void cancelCell(item.cellId!)}
                        >
                          cancel
                        </button>
                      )}
                      {item.kind === 'codemode' && item.code && (
                        <button
                          type="button"
                          class="tui-chip"
                          disabled={!operatorUnlocked}
                          onClick={() => forkToComposer(item)}
                          title={
                            operatorUnlocked
                              ? 'Copy script into operator cell editor'
                              : 'Unlock operator session in Cfg to fork and run cells'
                          }
                        >
                          fork
                        </button>
                      )}
                    </div>
                  </div>

                  {isOpen && (
                    <div class="qjs-card-body">
                      {item.kind === 'codemode' && item.code && (
                        <div class="qjs-section">
                          <span class="section-label">SCRIPT</span>
                          <pre class="qjs-pre qjs-code">{item.code}</pre>
                        </div>
                      )}

                      {item.kind !== 'codemode' && item.arguments !== undefined && (
                        <div class="qjs-section">
                          <span class="section-label">ARGUMENTS</span>
                          <pre class="qjs-pre">{pretty(item.arguments)}</pre>
                        </div>
                      )}

                      {item.liveEvents && item.liveEvents.length > 0 && (
                        <div class="qjs-section">
                          <span class="section-label">LIVE EVENTS ({item.liveEvents.length})</span>
                          <div class="qjs-event-stream">
                            {item.liveEvents.map((ev, ei) => (
                              <div class={`qjs-ev qjs-ev-${ev.type}`} key={`${ev.id ?? ei}-${ev.type}`}>
                                <span class="qjs-ev-type">{ev.type}</span>
                                <span class="qjs-ev-text">
                                  {ev.type === 'output'
                                    ? ev.text
                                    : ev.type === 'tool_call'
                                      ? `${ev.name} ${pretty(ev.arguments)}`
                                      : ev.type === 'tool_result'
                                        ? `${ev.name} → ${ev.is_error ? 'ERROR' : 'ok'}`
                                        : ev.type === 'error'
                                          ? ev.message
                                          : ev.status}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {item.status !== 'running' && item.result !== undefined && (
                        <div class="qjs-section">
                          <span class="section-label">
                            RESULT{item.truncated ? ' (TRUNCATED)' : ''}
                          </span>
                          <pre class="qjs-pre">{pretty(item.result)}</pre>
                        </div>
                      )}
                    </div>
                  )}
                </article>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
