import { useEffect, useRef, useState } from 'preact/hooks'

export type ThinkingEntry = {
  id: string
  turnKey?: string
  step?: number
  reasoning: string
  narration?: string
  model?: string
  streaming?: boolean
  createdAt?: number
}

type Props = {
  entries: ThinkingEntry[]
  liveReasoning: string
  liveTurnKey: string | null
  highlightedId: string | null
  memoryBusy: boolean
  canSaveMemory: boolean
  onSaveMemory: (text: string, key: string, modelTag?: string) => void
}

export function ThinkingPane({
  entries,
  liveReasoning,
  liveTurnKey,
  highlightedId,
  memoryBusy,
  canSaveMemory,
  onSaveMemory,
}: Props) {
  const [filter, setFilter] = useState('')
  const [collapsedIds, setCollapsedIds] = useState<Record<string, boolean>>({})
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (liveReasoning) {
      scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight })
    }
  }, [liveReasoning])

  useEffect(() => {
    if (!highlightedId) return
    const el = scrollRef.current?.querySelector(`[data-think-id="${CSS.escape(highlightedId)}"]`)
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }, [highlightedId])

  const q = filter.trim().toLowerCase()
  const filtered = entries
    .map((entry, origIdx) => ({ entry, origIdx }))
    .filter(({ entry }) => {
      if (!q) return true
      return (
        entry.reasoning.toLowerCase().includes(q) ||
        (entry.narration || '').toLowerCase().includes(q)
      )
    })

  function copyText(id: string, text: string) {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        setCopiedId(id)
        window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1200)
      })
      .catch(() => {
        // Clipboard unavailable (e.g. non-HTTPS origin or denied permission).
      })
  }

  return (
    <div class="pane-inner thinking-pane">
      <div class="pane-toolbar">
        <input
          type="text"
          class="tui-input pane-filter"
          placeholder="filter thinking / observations…"
          value={filter}
          onInput={(e) => setFilter(e.currentTarget.value)}
          aria-label="Filter thinking entries"
        />
        <span class="provenance-badge" title="Display-only: never re-injected into LLM context">
          DISPLAY-ONLY
        </span>
      </div>

      <div class="pane-scroll" ref={scrollRef}>
        {filtered.length === 0 && !liveReasoning ? (
          <div class="tui-empty">
            <p>no thinking captured yet.</p>
            <p class="tui-muted">
              reasoning tokens (<code>reasoning_content</code> / <code>&lt;think&gt;</code>) and
              mid-turn narration stream here separately from final replies.
            </p>
          </div>
        ) : (
          <div class="think-list">
            {filtered.map(({ entry, origIdx }) => {
              const collapsed = Boolean(collapsedIds[entry.id])
              const combined = [entry.reasoning, entry.narration].filter(Boolean).join('\n\n')
              const isHighlighted = highlightedId === entry.id
              return (
                <article
                  key={entry.id}
                  data-think-id={entry.id}
                  class={`think-card ${isHighlighted ? 'is-highlighted' : ''}`}
                >
                  <div class="think-card-head">
                    <button
                      type="button"
                      class="think-toggle"
                      onClick={() =>
                        setCollapsedIds((prev) => ({ ...prev, [entry.id]: !prev[entry.id] }))
                      }
                    >
                      <span>{collapsed ? '▸' : '▾'}</span>
                      <span class="think-label">
                        THINK #{origIdx + 1}
                        {entry.step !== undefined ? ` · step ${entry.step + 1}` : ''}
                      </span>
                    </button>
                    <div class="think-actions">
                      <button
                        type="button"
                        class="tui-chip"
                        onClick={() => copyText(entry.id, combined)}
                      >
                        {copiedId === entry.id ? 'copied' : 'copy'}
                      </button>
                      {canSaveMemory && (
                        <button
                          type="button"
                          class="tui-chip"
                          disabled={memoryBusy}
                          onClick={() => onSaveMemory(combined, entry.id, entry.model)}
                          title="Save this observation to shared memory"
                        >
                          → mem
                        </button>
                      )}
                    </div>
                  </div>

                  {!collapsed && (
                    <div class="think-card-body">
                      {entry.reasoning && <pre class="think-pre">{entry.reasoning}</pre>}
                      {entry.narration && (
                        <div class="think-narration">
                          <span class="section-label">NARRATION</span>
                          <pre class="think-pre">{entry.narration}</pre>
                        </div>
                      )}
                    </div>
                  )}
                </article>
              )
            })}

            {liveReasoning && (
              <article class="think-card is-live">
                <div class="think-card-head">
                  <span class="think-label">
                    <span class="live-dot" /> STREAMING
                    {liveTurnKey ? ` · ${liveTurnKey.slice(-6)}` : ''}
                  </span>
                </div>
                <div class="think-card-body">
                  <pre class="think-pre">{liveReasoning}</pre>
                </div>
              </article>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
