import { useEffect, useRef } from 'preact/hooks'
import type { ChatMessage, CodemodeStats, ScopeStatusView } from '../bridge.ts'
import { Markdown } from '../lib/markdown.tsx'

export type InlineLinkChip = {
  id: string
  target: 'thinking' | 'tools'
  label: string
  isError?: boolean
}

type Props = {
  messages: ChatMessage[]
  liveContent: string
  chipsByMessageIndex: Record<number, InlineLinkChip[]>
  suggestions: string[]
  draft: string
  useTools: boolean
  busy: boolean
  hasModelConfigured: boolean
  bridgeOnline: boolean
  error: string
  savedNoticeId: string | null
  memoryBusy: boolean
  scopeStatus: ScopeStatusView | null
  engagementSlug: string | null
  codemodeStats: CodemodeStats | null
  modelLabel: string
  onDraftChange: (val: string) => void
  onToggleTools: () => void
  onSend: (text?: string) => void
  onStop: () => void
  onDismissError: () => void
  onSaveMemory: (text: string, key: string, modelTag?: string) => void
  onJumpToChip: (chip: InlineLinkChip) => void
  onOpenStatus: () => void
}

export function ChatPane({
  messages,
  liveContent,
  chipsByMessageIndex,
  suggestions,
  draft,
  useTools,
  busy,
  hasModelConfigured,
  bridgeOnline,
  error,
  savedNoticeId,
  memoryBusy,
  scopeStatus,
  engagementSlug,
  codemodeStats,
  modelLabel,
  onDraftChange,
  onToggleTools,
  onSend,
  onStop,
  onDismissError,
  onSaveMemory,
  onJumpToChip,
  onOpenStatus,
}: Props) {
  const scrollRef = useRef<HTMLDivElement>(null)
  const canSend = Boolean(hasModelConfigured && draft.trim() && !busy && bridgeOnline)

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight })
  }, [messages, liveContent, busy])

  const scopeBadge = scopeStatus?.armed
    ? `ARMED:${scopeStatus.handle || '?'}`
    : 'LAB'
  const qjsBadge = codemodeStats
    ? `${codemodeStats.active_cells}/${codemodeStats.max_workers}${codemodeStats.queued_cells > 0 ? `+${codemodeStats.queued_cells}q` : ''}`
    : '—'

  return (
    <div class="pane-inner chat-pane">
      <div class="pane-scroll chat-scroll" ref={scrollRef} aria-live="polite">
        {messages.length === 0 && !liveContent ? (
          <div class="chat-welcome">
            <p class="welcome-kicker">
              <span /> OPERATOR WORKBENCH
            </p>
            <h2 class="chat-welcome-title">
              Ready<span class="accent-period">.</span>
            </h2>
            <div class="suggestion-list compact">
              {suggestions.map((s) => (
                <button
                  type="button"
                  class="suggestion"
                  key={s}
                  onClick={() => onSend(s)}
                  disabled={!hasModelConfigured || busy || !bridgeOnline}
                >
                  <span>{s}</span>
                  <span class="suggestion-arrow" aria-hidden="true">
                    ↗
                  </span>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div class="chat-thread">
            {messages.map((message, idx) => {
              const key = message.message_id || `${idx}-${message.role}`
              const chips = chipsByMessageIndex[idx] || []
              return (
                <article class={`tui-msg ${message.role}`} key={key}>
                  <div class="tui-msg-head">
                    <span class="tui-msg-author">
                      {message.role === 'user' ? 'YOU' : 'DA'}
                    </span>
                    {chips.length > 0 && (
                      <div class="inline-chips">
                        {chips.map((chip) => (
                          <button
                            key={`${chip.target}-${chip.id}`}
                            type="button"
                            class={`tui-chip inline-link-chip ${chip.isError ? 'danger' : ''}`}
                            onClick={() => onJumpToChip(chip)}
                          >
                            {chip.label}
                          </button>
                        ))}
                      </div>
                    )}
                    {message.role === 'assistant' && bridgeOnline && (
                      <button
                        type="button"
                        class="tui-chip ml-auto"
                        disabled={memoryBusy}
                        onClick={() =>
                          onSaveMemory(
                            message.content,
                            key,
                            typeof message.metadata?.model === 'string'
                              ? message.metadata.model
                              : undefined,
                          )
                        }
                      >
                        {savedNoticeId === key ? 'saved' : '→ mem'}
                      </button>
                    )}
                  </div>
                  <div class="tui-msg-body">
                    {message.role === 'assistant' ? (
                      <Markdown content={message.content} />
                    ) : (
                      <p class="tui-user-text">{message.content}</p>
                    )}
                  </div>
                </article>
              )
            })}

            {liveContent && (
              <article class="tui-msg assistant is-live">
                <div class="tui-msg-head">
                  <span class="tui-msg-author">
                    <span class="live-dot" /> DA
                  </span>
                </div>
                <div class="tui-msg-body">
                  <Markdown content={liveContent} />
                </div>
              </article>
            )}

            {busy && !liveContent && (
              <div class="tui-busy-row">
                <span class="live-dot" /> thinking / running tools…
              </div>
            )}
          </div>
        )}
      </div>

      {/* Live status bar directly above the chat input */}
      <div class="chat-statusbar" role="status" aria-label="Live hunt status">
        <button type="button" class="status-item" onClick={onOpenStatus} title="Open Status view">
          <span class={`status-flag ${scopeStatus?.armed ? 'armed' : ''}`}>
            SCOPE {scopeBadge}
          </span>
        </button>
        <span class="status-sep">│</span>
        <span class="status-item" title="Active engagement">
          ENG {engagementSlug || 'none'}
        </span>
        <span class="status-sep">│</span>
        <span class="status-item" title="QuickJS codemode workers">
          QJS {qjsBadge}
        </span>
        <span class="status-sep">│</span>
        <span class="status-item status-model" title={modelLabel}>
          {modelLabel}
        </span>
        <button
          type="button"
          class="tui-chip ml-auto status-detail-btn"
          onClick={onOpenStatus}
        >
          details ↗
        </button>
      </div>

      <div class="chat-composer-wrap">
        {error && (
          <div class="error-banner" role="alert">
            <span>{error}</span>
            <button type="button" onClick={onDismissError} aria-label="Dismiss error">
              ×
            </button>
          </div>
        )}
        <form
          class="tui-composer"
          onSubmit={(e) => {
            e.preventDefault()
            onSend()
          }}
        >
          <textarea
            aria-label="Message"
            placeholder={
              hasModelConfigured
                ? 'message model (quickjs + meta fallback)…'
                : 'configure model endpoint in Cfg first…'
            }
            value={draft}
            onInput={(e) => onDraftChange(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                onSend()
              }
            }}
            rows={2}
          />
          <div class="composer-bottom">
            <div class="composer-left">
              <button
                type="button"
                class={`tools-toggle ${useTools ? 'active' : ''}`}
                onClick={onToggleTools}
              >
                {useTools ? 'QJS+META ON' : 'TOOLS OFF'}
              </button>
              <span class="composer-hint">Enter send · Shift+Enter newline</span>
            </div>
            {busy ? (
              <button type="button" class="tui-chip danger send-stop-btn" onClick={onStop}>
                STOP ■
              </button>
            ) : (
              <button class="send-button" type="submit" disabled={!canSend} aria-label="Send message">
                ↑
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  )
}
