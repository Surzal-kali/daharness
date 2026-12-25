import { useEffect, useRef, useState } from 'preact/hooks'
import './app.css'
import { bridge, BridgeError, type ChatMessage, type ChatSession, type MemoryEntry } from './bridge.ts'

type ViewTab = 'chat' | 'memories'

type CompletionResponse = {
  choices?: Array<{
    message?: {
      content?: string
    }
  }>
  error?: {
    message?: string
  }
}

const suggestions = [
  'What can this harness help me do?',
  'Help me understand the tool registry',
  'Summarize my current setup',
]

function getErrorMessage(data: unknown, fallback: string) {
  if (
    typeof data === 'object' &&
    data !== null &&
    'error' in data &&
    typeof data.error === 'object' &&
    data.error !== null &&
    'message' in data.error &&
    typeof data.error.message === 'string'
  ) {
    return data.error.message
  }

  return fallback
}

function upsertSession(list: ChatSession[], session: ChatSession): ChatSession[] {
  const next = list.filter((item) => item.session_id !== session.session_id)
  next.unshift(session)
  return next
}

export function App() {
  const [baseUrl, setBaseUrl] = useState('')
  const [model, setModel] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [draft, setDraft] = useState('')
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [sessions, setSessions] = useState<ChatSession[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [bridgeStatus, setBridgeStatus] = useState<'loading' | 'online' | 'unauthorized' | 'offline'>('loading')
  const [activeTab, setActiveTab] = useState<ViewTab>('chat')
  const [memories, setMemories] = useState<MemoryEntry[]>([])
  const [memoryNamespace, setMemoryNamespace] = useState('chat')
  const [memoryQuery, setMemoryQuery] = useState('')
  const [memoryDraft, setMemoryDraft] = useState('')
  const [memoryIncludeShared, setMemoryIncludeShared] = useState(false)
  const [memorySearchMode, setMemorySearchMode] = useState('')
  const [memoryWarning, setMemoryWarning] = useState('')
  const [memoryBusy, setMemoryBusy] = useState(false)
  const [savedNoticeId, setSavedNoticeId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const messageListRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    messageListRef.current?.scrollTo({
      top: messageListRef.current.scrollHeight,
      behavior: 'smooth',
    })
  }, [messages, busy])

  useEffect(() => {
    let cancelled = false
    bridge
      .listSessions()
      .then((list) => {
        if (cancelled) return
        setSessions(list)
        setBridgeStatus('online')
      })
      .catch((caught) => {
        if (cancelled) return
        if (caught instanceof BridgeError && caught.status === 401) {
          setBridgeStatus('unauthorized')
          return
        }
        setBridgeStatus('offline')
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (activeTab === 'memories' && activeSessionId && bridgeStatus === 'online') {
      void refreshMemories(activeSessionId, memoryNamespace, memoryQuery, memoryIncludeShared)
    } else if (activeTab === 'memories' && !activeSessionId) {
      setMemories([])
      setMemorySearchMode('')
      setMemoryWarning('')
    }
  }, [activeTab, activeSessionId, memoryNamespace, memoryIncludeShared, bridgeStatus])

  const canSend = Boolean(baseUrl.trim() && model.trim() && draft.trim() && !busy)

  async function ensureSession(): Promise<string | null> {
    if (activeSessionId) return activeSessionId
    if (bridgeStatus === 'offline' || bridgeStatus === 'unauthorized') return null
    try {
      const created = await bridge.createSession()
      setSessions((current) => upsertSession(current, created))
      setActiveSessionId(created.session_id)
      setBridgeStatus('online')
      return created.session_id
    } catch (caught) {
      setBridgeStatus(caught instanceof BridgeError && caught.status === 401 ? 'unauthorized' : 'offline')
      return null
    }
  }

  async function selectSession(sessionId: string) {
    setError('')
    setActiveSessionId(sessionId)
    try {
      const data = await bridge.getChat(sessionId)
      const filtered = data.messages.filter(
        (m): m is ChatMessage => m.role === 'user' || m.role === 'assistant',
      )
      setMessages(filtered)
      setSessions((current) => upsertSession(current, data.session))
      setBridgeStatus('online')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to load conversation.')
    }
  }

  async function removeSession(sessionId: string) {
    setError('')
    try {
      await bridge.deleteSession(sessionId)
      setSessions((current) => current.filter((item) => item.session_id !== sessionId))
      if (activeSessionId === sessionId) {
        setActiveSessionId(null)
        setMessages([])
        setMemories([])
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to delete conversation.')
    }
  }

  async function refreshMemories(
    sessionId = activeSessionId,
    namespace = memoryNamespace,
    q = memoryQuery,
    includeShared = memoryIncludeShared,
  ) {
    if (!sessionId) return
    setMemoryBusy(true)
    setMemoryWarning('')
    try {
      const result = await bridge.listOrSearchMemories(sessionId, {
        namespace: namespace.trim() || 'chat',
        q,
        includeShared,
      })
      setMemories(result.memories)
      setMemorySearchMode(result.search_mode)
      setMemoryWarning(result.warning || '')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to load memories.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function saveMemory(text: string, noticeKey?: string) {
    const clean = text.trim()
    if (!clean) return
    setMemoryBusy(true)
    setError('')
    try {
      const sessionId = await ensureSession()
      if (!sessionId) {
        throw new Error(
          bridgeStatus === 'unauthorized'
            ? 'Bridge auth failed (401) — restart Vite with GATEWAY_API_KEY configured.'
            : 'Bridge is offline — start api_gateway.py to save memories.',
        )
      }
      await bridge.remember(sessionId, clean, memoryNamespace.trim() || 'chat')
      setMemoryDraft('')
      if (noticeKey) {
        setSavedNoticeId(noticeKey)
        window.setTimeout(() => {
          setSavedNoticeId((current) => (current === noticeKey ? null : current))
        }, 1600)
      }
      if (activeTab === 'memories') {
        await refreshMemories(sessionId, memoryNamespace, memoryQuery, memoryIncludeShared)
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to save memory.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function forgetMemory(memoryId: string) {
    if (!activeSessionId) return
    setMemoryBusy(true)
    setError('')
    try {
      await bridge.forget(activeSessionId, memoryId, memoryNamespace.trim() || 'chat')
      setMemories((current) => current.filter((item) => item.id !== memoryId))
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to delete memory.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function sendMessage(text = draft) {
    const content = text.trim()
    const endpointBase = baseUrl.trim().replace(/\/+$/, '')
    if (!content || !endpointBase || !model.trim() || busy) return

    const conversation: ChatMessage[] = [...messages, { role: 'user', content }]
    setMessages(conversation)
    setDraft('')
    setError('')
    setBusy(true)

    const sessionId = await ensureSession()
    if (sessionId) {
      bridge
        .appendMessage(sessionId, 'user', content)
        .then(({ message, session }) => {
          setSessions((current) => upsertSession(current, session))
          setMessages((current) =>
            current.map((item, idx) =>
              idx === conversation.length - 1 && !item.message_id ? message : item,
            ),
          )
        })
        .catch((caught) => {
          setBridgeStatus(caught instanceof BridgeError && caught.status === 401 ? 'unauthorized' : 'offline')
        })
    }

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      }
      if (apiKey.trim()) headers.Authorization = `Bearer ${apiKey.trim()}`

      const response = await fetch(`${endpointBase}/chat/completions`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: model.trim(),
          messages: conversation.map((m) => ({ role: m.role, content: m.content })),
        }),
      })

      const responseText = await response.text()
      let data: CompletionResponse
      try {
        data = JSON.parse(responseText) as CompletionResponse
      } catch {
        throw new Error(
          response.ok
            ? 'The endpoint returned an unreadable response.'
            : responseText || `Request failed (${response.status}).`,
        )
      }

      if (!response.ok) {
        throw new Error(
          getErrorMessage(data, `Request failed (${response.status}).`),
        )
      }

      const reply = data.choices?.[0]?.message?.content
      if (typeof reply !== 'string' || !reply.trim()) {
        throw new Error('The endpoint returned no assistant message.')
      }

      const assistantMsg: ChatMessage = { role: 'assistant', content: reply }
      setMessages((current) => [...current, assistantMsg])

      if (sessionId) {
        bridge
          .appendMessage(sessionId, 'assistant', reply)
          .then(({ session }) => {
            setSessions((current) => upsertSession(current, session))
          })
          .catch((caught) => {
            setBridgeStatus(caught instanceof BridgeError && caught.status === 401 ? 'unauthorized' : 'offline')
          })
      }
    } catch (caught) {
      setError(
        caught instanceof Error
          ? `${caught.message} If this looks like a network error, check the endpoint URL, TLS, and its CORS settings.`
          : 'The request failed. Check the endpoint URL and CORS settings.',
      )
    } finally {
      setBusy(false)
    }
  }

  function startNewChat() {
    setActiveSessionId(null)
    setMessages([])
    setDraft('')
    setError('')
    setMemories([])
    setActiveTab('chat')
  }

  const activeSession = sessions.find((s) => s.session_id === activeSessionId) || null

  return (
    <div class="workspace">
      <aside class="sidebar">
        <a class="brand" href="#" aria-label="DA Harness home">
          <span class="brand-mark">DA</span>
          <span>
            <strong>daHARNESS</strong>
            <small>LOCAL CONTROL PLANE</small>
          </span>
        </a>

        <button class="new-chat-button" onClick={startNewChat}>
          <span aria-hidden="true">+</span>
          New conversation
        </button>

        <div class="sidebar-section">
          <p class="section-label">WORKSPACE</p>
          <button
            class={`nav-item nav-button ${activeTab === 'chat' ? 'active' : ''}`}
            onClick={() => setActiveTab('chat')}
          >
            <span class="nav-dot" />
            <span>Chat</span>
            <span class="nav-tag">{activeSession ? activeSession.message_count ?? messages.length : 'NEW'}</span>
          </button>
          <button
            class={`nav-item nav-button ${activeTab === 'memories' ? 'active' : ''}`}
            onClick={() => setActiveTab('memories')}
          >
            <span class="nav-icon" aria-hidden="true">◇</span>
            <span>Memories</span>
            <span class="nav-tag">{memoryNamespace}</span>
          </button>
          <div class="nav-item muted">
            <span class="nav-icon" aria-hidden="true">◇</span>
            <span>Tool registry</span>
            <span class="coming-soon">SOON</span>
          </div>
        </div>

        {sessions.length > 0 && (
          <div class="sidebar-section session-history">
            <p class="section-label">SAVED SESSIONS</p>
            <ul class="session-list">
              {sessions.map((session) => (
                <li
                  key={session.session_id}
                  class={`session-item ${session.session_id === activeSessionId ? 'active' : ''}`}
                >
                  <button
                    class="session-select"
                    onClick={() => void selectSession(session.session_id)}
                    title={session.title}
                  >
                    <span class="session-title">{session.title}</span>
                    <span class="session-count">{session.message_count ?? 0}</span>
                  </button>
                  <button
                    class="session-delete"
                    onClick={() => void removeSession(session.session_id)}
                    aria-label={`Delete ${session.title}`}
                    title="Delete session"
                  >
                    ×
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}

        <section class="connection-panel" aria-labelledby="connection-title">
          <div class="connection-heading">
            <div>
              <p class="section-label">MODEL CONNECTION</p>
              <h2 id="connection-title">OpenAI-compatible</h2>
            </div>
            <span class={`connection-indicator ${baseUrl.trim() && model.trim() ? 'configured' : ''}`} />
          </div>

          <label class="field-label" for="endpoint">API base URL</label>
          <input
            id="endpoint"
            class="field-input"
            type="url"
            placeholder="https://model-host:port/v1"
            value={baseUrl}
            onInput={(event) => setBaseUrl(event.currentTarget.value)}
            autocomplete="url"
          />
          <p class="field-hint">The chat endpoint path is added automatically.</p>

          <label class="field-label" for="model">Model</label>
          <input
            id="model"
            class="field-input"
            type="text"
            placeholder="model-name"
            value={model}
            onInput={(event) => setModel(event.currentTarget.value)}
            autocomplete="off"
          />

          <label class="field-label" for="api-key">
            API key <span class="optional-label">OPTIONAL</span>
          </label>
          <input
            id="api-key"
            class="field-input"
            type="password"
            placeholder="only if needed"
            value={apiKey}
            onInput={(event) => setApiKey(event.currentTarget.value)}
            autocomplete="new-password"
          />
          <p class="security-note">
            Kept in memory only; cleared when you reload. Avoid using a long-lived key on shared devices.
          </p>
        </section>

        <div class="sidebar-footer">
          <span class={`footer-pulse ${bridgeStatus === 'online' ? 'online' : ''}`} />
          <span>
            {bridgeStatus === 'online'
              ? 'Bridge connected (/bridge)'
              : bridgeStatus === 'unauthorized'
                ? 'Bridge 401 · missing API key'
                : bridgeStatus === 'offline'
                  ? 'Bridge offline · local only'
                  : 'Connecting to bridge…'}
          </span>
        </div>
      </aside>

      <main class="main-panel">
        <header class="topbar">
          <div class="breadcrumb">
            <span>Workspace</span>
            <span class="breadcrumb-slash">/</span>
            <strong>{activeTab === 'chat' ? activeSession?.title || 'Chat' : 'Memories'}</strong>
          </div>
          <div class="topbar-status">
            <span class="status-lock" aria-hidden="true">◇</span>
            <span>
              {activeSession
                ? `Session ${activeSession.session_id}`
                : 'Endpoint settings stay in this tab'}
            </span>
          </div>
        </header>

        {activeTab === 'chat' ? (
          <>
            <section class="conversation">
              {messages.length === 0 ? (
                <div class="welcome">
                  <div class="welcome-kicker"><span /> OPERATOR CONSOLE</div>
                  <h1>Good to have you<br />back<span class="accent-period">.</span></h1>

                  <div class="suggestions">
                    <p class="section-label">TRY ASKING</p>
                    <div class="suggestion-list">
                      {suggestions.map((suggestion) => (
                        <button
                          class="suggestion"
                          key={suggestion}
                          onClick={() => void sendMessage(suggestion)}
                          disabled={!baseUrl.trim() || !model.trim() || busy}
                        >
                          <span>{suggestion}</span>
                          <span class="suggestion-arrow" aria-hidden="true">↗</span>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div class="message-list" ref={messageListRef} aria-live="polite">
                  {messages.map((message, index) => {
                    const noticeKey = message.message_id || `${index}-${message.role}`
                    return (
                      <article class={`message ${message.role}`} key={noticeKey}>
                        <div class="message-avatar">{message.role === 'user' ? 'YOU' : 'DA'}</div>
                        <div class="message-body">
                          <div class="message-header">
                            <p class="message-author">{message.role === 'user' ? 'You' : 'Assistant'}</p>
                            {message.role === 'assistant' && bridgeStatus === 'online' && (
                              <button
                                class="remember-button"
                                onClick={() => void saveMemory(message.content, noticeKey)}
                                disabled={memoryBusy}
                              >
                                {savedNoticeId === noticeKey ? 'Saved' : 'Remember'}
                              </button>
                            )}
                          </div>
                          <p class="message-content">{message.content}</p>
                        </div>
                      </article>
                    )
                  })}
                  {busy && (
                    <article class="message assistant">
                      <div class="message-avatar">DA</div>
                      <div class="message-body">
                        <p class="message-author">Assistant</p>
                        <p class="thinking"><span /><span /><span /> Thinking</p>
                      </div>
                    </article>
                  )}
                </div>
              )}
            </section>

            <div class="composer-wrap">
              {error && (
                <div class="error-banner" role="alert">
                  <span>{error}</span>
                  <button onClick={() => setError('')} aria-label="Dismiss error">×</button>
                </div>
              )}
              <form
                class="composer"
                onSubmit={(event) => {
                  event.preventDefault()
                  void sendMessage()
                }}
              >
                <textarea
                  aria-label="Message"
                  placeholder="Message your model..."
                  value={draft}
                  onInput={(event) => setDraft(event.currentTarget.value)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' && !event.shiftKey) {
                      event.preventDefault()
                      void sendMessage()
                    }
                  }}
                  rows={2}
                />
                <div class="composer-bottom">
                  <span class="composer-hint">Enter to send <span>·</span> Shift + Enter for a new line</span>
                  <button class="send-button" type="submit" disabled={!canSend} aria-label="Send message">
                    {busy ? '...' : '↑'}
                  </button>
                </div>
              </form>
            </div>
          </>
        ) : (
          <section class="memory-panel">
            {error && (
              <div class="error-banner" role="alert">
                <span>{error}</span>
                <button onClick={() => setError('')} aria-label="Dismiss error">×</button>
              </div>
            )}

            <div class="memory-toolbar">
              <form
                class="memory-search-form"
                onSubmit={(event) => {
                  event.preventDefault()
                  void refreshMemories(activeSessionId, memoryNamespace, memoryQuery, memoryIncludeShared)
                }}
              >
                <input
                  class="field-input memory-query-input"
                  type="text"
                  placeholder="Search memories (semantic with keyword fallback)…"
                  value={memoryQuery}
                  onInput={(event) => setMemoryQuery(event.currentTarget.value)}
                />
                <input
                  class="field-input memory-ns-input"
                  type="text"
                  placeholder="namespace"
                  value={memoryNamespace}
                  onInput={(event) => setMemoryNamespace(event.currentTarget.value)}
                  aria-label="Memory namespace"
                />
                <label class="memory-checkbox">
                  <input
                    type="checkbox"
                    checked={memoryIncludeShared}
                    onChange={(event) => setMemoryIncludeShared(event.currentTarget.checked)}
                  />
                  <span>All sessions</span>
                </label>
                <button class="memory-action-button" type="submit" disabled={!activeSessionId || memoryBusy}>
                  Search
                </button>
              </form>
              {memorySearchMode && (
                <p class="memory-meta">
                  Mode: <code>{memorySearchMode}</code>
                  {memoryWarning ? ` · ${memoryWarning}` : ''}
                </p>
              )}
            </div>

            <form
              class="memory-add-form"
              onSubmit={(event) => {
                event.preventDefault()
                void saveMemory(memoryDraft)
              }}
            >
              <textarea
                class="field-input"
                rows={2}
                placeholder="Store a note or fact in this session's memory…"
                value={memoryDraft}
                onInput={(event) => setMemoryDraft(event.currentTarget.value)}
              />
              <button
                class="memory-action-button primary"
                type="submit"
                disabled={!memoryDraft.trim() || memoryBusy || bridgeStatus !== 'online'}
              >
                {memoryBusy ? 'Saving…' : 'Remember'}
              </button>
            </form>

            {bridgeStatus !== 'online' ? (
              <p class="memory-empty">
                {bridgeStatus === 'unauthorized'
                  ? 'Bridge rejected authentication (401). Set GATEWAY_API_KEY and restart the Vite server.'
                  : 'Bridge is offline. Start api_gateway.py to browse or store memories.'}
              </p>
            ) : !activeSessionId ? (
              <p class="memory-empty">Select a saved session or store a note above to create one.</p>
            ) : memories.length === 0 ? (
              <p class="memory-empty">No memories found in namespace “{memoryNamespace}”.</p>
            ) : (
              <ul class="memory-list">
                {memories.map((entry) => (
                  <li class="memory-card" key={entry.id}>
                    <div class="memory-card-head">
                      <span class="memory-id">{entry.id}</span>
                      {typeof entry.distance === 'number' && (
                        <span class="memory-distance">dist {entry.distance.toFixed(3)}</span>
                      )}
                      <button
                        class="session-delete"
                        onClick={() => void forgetMemory(entry.id)}
                        disabled={memoryBusy}
                        aria-label={`Delete memory ${entry.id}`}
                        title="Forget memory"
                      >
                        ×
                      </button>
                    </div>
                    <p class="memory-doc">{entry.document}</p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
      </main>
    </div>
  )
}
