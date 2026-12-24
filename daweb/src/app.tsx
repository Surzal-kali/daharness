import { useEffect, useRef, useState } from 'preact/hooks'
import './app.css'

type Message = {
  role: 'user' | 'assistant'
  content: string
}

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

export function App() {
  const [baseUrl, setBaseUrl] = useState('')
  const [model, setModel] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [draft, setDraft] = useState('')
  const [messages, setMessages] = useState<Message[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const messageListRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    messageListRef.current?.scrollTo({
      top: messageListRef.current.scrollHeight,
      behavior: 'smooth',
    })
  }, [messages, busy])

  const canSend = Boolean(baseUrl.trim() && model.trim() && draft.trim() && !busy)

  async function sendMessage(text = draft) {
    const content = text.trim()
    const endpointBase = baseUrl.trim().replace(/\/+$/, '')
    if (!content || !endpointBase || !model.trim() || busy) return

    const conversation = [...messages, { role: 'user' as const, content }]
    setMessages(conversation)
    setDraft('')
    setError('')
    setBusy(true)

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
          messages: conversation,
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
      setMessages((current) => [...current, { role: 'assistant', content: reply }])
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
    setMessages([])
    setDraft('')
    setError('')
  }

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
          <div class="nav-item active">
            <span class="nav-dot" />
            <span>Chat</span>
            <span class="nav-tag">BETA</span>
          </div>
          <div class="nav-item muted">
            <span class="nav-icon" aria-hidden="true">◇</span>
            <span>Tool registry</span>
            <span class="coming-soon">SOON</span>
          </div>
        </div>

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
          <span class="footer-pulse" />
          <span>Direct browser connection</span>
        </div>
      </aside>

      <main class="main-panel">
        <header class="topbar">
          <div class="breadcrumb">
            <span>Workspace</span>
            <span class="breadcrumb-slash">/</span>
            <strong>Chat</strong>
          </div>
          <div class="topbar-status">
            <span class="status-lock" aria-hidden="true">◇</span>
            <span>Endpoint settings stay in this tab</span>
          </div>
        </header>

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
              {messages.map((message, index) => (
                <article class={`message ${message.role}`} key={`${index}-${message.role}`}>
                  <div class="message-avatar">{message.role === 'user' ? 'YOU' : 'DA'}</div>
                  <div class="message-body">
                    <p class="message-author">{message.role === 'user' ? 'You' : 'Assistant'}</p>
                    <p class="message-content">{message.content}</p>
                  </div>
                </article>
              ))}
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
      </main>
    </div>
  )
}
