import { useEffect, useRef, useState } from 'preact/hooks'
import './app.css'
import {
  bridge,
  BridgeError,
  type ChatMessage,
  type ChatSession,
  type MemoryEntry,
} from './bridge.ts'

type ViewTab = 'chat' | 'memories' | 'settings'
type AuthGateState = 'loading' | 'unconfigured' | 'locked' | 'authenticated' | 'offline'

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

const ENDPOINT_STORAGE_KEY = 'daweb.endpointSettings.v1'

const suggestions = [
  'What can this harness help me do?',
  'Help me understand the tool registry',
  'Summarize my current setup',
]

function loadSavedEndpoints(): { baseUrl: string; model: string } {
  try {
    const raw = window.localStorage.getItem(ENDPOINT_STORAGE_KEY)
    if (!raw) return { baseUrl: '', model: '' }
    const parsed = JSON.parse(raw) as { baseUrl?: unknown; model?: unknown }
    return {
      baseUrl: typeof parsed.baseUrl === 'string' ? parsed.baseUrl : '',
      model: typeof parsed.model === 'string' ? parsed.model : '',
    }
  } catch {
    return { baseUrl: '', model: '' }
  }
}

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
  const initialEndpoints = loadSavedEndpoints()
  const [authState, setAuthState] = useState<AuthGateState>('loading')
  const [authUser, setAuthUser] = useState<string | null>(null)
  const [loginUsername, setLoginUsername] = useState('operator')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loginBusy, setLoginBusy] = useState(false)

  const [baseUrl, setBaseUrl] = useState(initialEndpoints.baseUrl)
  const [model, setModel] = useState(initialEndpoints.model)
  const [apiKey, setApiKey] = useState('')
  const [draft, setDraft] = useState('')
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [sessions, setSessions] = useState<ChatSession[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [bridgeStatus, setBridgeStatus] = useState<'loading' | 'online' | 'unauthorized' | 'offline'>('loading')
  const [activeTab, setActiveTab] = useState<ViewTab>('chat')
  const [memories, setMemories] = useState<MemoryEntry[]>([])
  const [memoryNamespace, setMemoryNamespace] = useState('engagement')
  const [availableNamespaces, setAvailableNamespaces] = useState<string[]>(['engagement'])
  const [customNamespaceMode, setCustomNamespaceMode] = useState(false)
  const [memoryQuery, setMemoryQuery] = useState('')
  const [memoryDraft, setMemoryDraft] = useState('')
  const [memoryAgentFilter, setMemoryAgentFilter] = useState('')
  const [memorySearchMode, setMemorySearchMode] = useState('')
  const [memoryWarning, setMemoryWarning] = useState('')
  const [memoryBusy, setMemoryBusy] = useState(false)
  const [operatorStatus, setOperatorStatus] = useState<'unknown' | 'enabled' | 'disabled' | 'unauthorized'>('unknown')
  const [operatorError, setOperatorError] = useState('')
  const [operatorKeyInput, setOperatorKeyInput] = useState('')
  const [operatorBusy, setOperatorBusy] = useState(false)
  const [operatorMessage, setOperatorMessage] = useState('')
  const [editingMemoryId, setEditingMemoryId] = useState<string | null>(null)
  const [editingMemoryDraft, setEditingMemoryDraft] = useState('')
  const [savedNoticeId, setSavedNoticeId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const messageListRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    try {
      window.localStorage.setItem(ENDPOINT_STORAGE_KEY, JSON.stringify({ baseUrl, model }))
    } catch {
      // Ignore storage quota or private-mode errors.
    }
  }, [baseUrl, model])

  useEffect(() => {
    messageListRef.current?.scrollTo({
      top: messageListRef.current.scrollHeight,
      behavior: 'smooth',
    })
  }, [messages, busy])

  function handleUnauthorized(caught: unknown): boolean {
    if (caught instanceof BridgeError && caught.status === 401) {
      setAuthState('locked')
      setAuthUser(null)
      setOperatorStatus('unauthorized')
      setBridgeStatus('unauthorized')
      return true
    }
    return false
  }

  async function loadWorkspaceSessions() {
    try {
      const list = await bridge.listSessions()
      setSessions(list)
      setBridgeStatus('online')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setBridgeStatus('offline')
    }
  }

  async function checkAuthStatus() {
    setAuthState('loading')
    setLoginError('')
    try {
      const status = await bridge.authStatus()
      setOperatorError(status.operator_error || '')
      if (!status.operator_enabled) {
        setOperatorStatus('disabled')
      } else {
        setOperatorStatus(status.operator_unlocked ? 'enabled' : 'unauthorized')
      }
      if (!status.auth_enabled) {
        setAuthState('unconfigured')
        setAuthUser(null)
        setBridgeStatus('offline')
        return
      }
      if (!status.authenticated) {
        setAuthState('locked')
        setAuthUser(null)
        setBridgeStatus('unauthorized')
        return
      }
      setAuthUser(status.username || 'operator')
      setAuthState('authenticated')
      await loadWorkspaceSessions()
    } catch {
      setAuthState('offline')
      setBridgeStatus('offline')
    }
  }

  useEffect(() => {
    void checkAuthStatus()
  }, [])

  useEffect(() => {
    if (authState === 'authenticated' && activeTab === 'memories' && bridgeStatus === 'online') {
      void refreshNamespaces()
      void refreshOperatorStatus()
      void refreshMemories(memoryNamespace, memoryQuery, memoryAgentFilter)
    }
    if (authState === 'authenticated' && activeTab === 'settings') {
      void refreshOperatorStatus()
    }
  }, [authState, activeTab, bridgeStatus])

  async function submitLogin() {
    if (!loginPassword) return
    setLoginBusy(true)
    setLoginError('')
    try {
      const res = await bridge.login(loginUsername.trim() || 'operator', loginPassword)
      setLoginPassword('')
      setAuthUser(res.username || 'operator')
      setAuthState('authenticated')
      setError('')
      await checkAuthStatus()
    } catch (caught) {
      if (caught instanceof BridgeError) {
        setLoginError(caught.message)
        if (caught.status === 503) setAuthState('unconfigured')
      } else {
        setLoginError('Unable to reach the bridge. Check that api_gateway.py is running.')
      }
    } finally {
      setLoginBusy(false)
    }
  }

  async function signOut() {
    try {
      await bridge.logout()
    } catch {
      // Clear local UI state even if the network call fails.
    }
    setAuthState('locked')
    setAuthUser(null)
    setOperatorStatus('unauthorized')
    setOperatorKeyInput('')
    setOperatorMessage('')
    setSessions([])
    setActiveSessionId(null)
    setMessages([])
    setMemories([])
    setApiKey('')
    setActiveTab('chat')
    setBridgeStatus('unauthorized')
  }

  async function unlockOperator() {
    const key = operatorKeyInput.trim()
    if (!key) return
    setOperatorBusy(true)
    setOperatorMessage('')
    setOperatorError('')
    try {
      await bridge.unlockOperator(key)
      setOperatorKeyInput('')
      setOperatorStatus('enabled')
      setOperatorMessage('Operator session unlocked via HttpOnly cookie.')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      if (caught instanceof BridgeError && caught.status === 503) {
        setOperatorStatus('disabled')
        setOperatorError(caught.message)
      } else {
        setOperatorStatus('unauthorized')
        setOperatorError(caught instanceof Error ? caught.message : 'Invalid OPERATOR_API_KEY.')
      }
    } finally {
      setOperatorBusy(false)
    }
  }

  async function lockOperator() {
    setOperatorBusy(true)
    setOperatorMessage('')
    setOperatorError('')
    try {
      await bridge.lockOperator()
      setOperatorStatus('unauthorized')
      setOperatorMessage('Operator session locked.')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setOperatorError(caught instanceof Error ? caught.message : 'Failed to lock operator session.')
    } finally {
      setOperatorBusy(false)
    }
  }

  const canSend = Boolean(baseUrl.trim() && model.trim() && draft.trim() && !busy)

  async function ensureSession(): Promise<string | null> {
    if (activeSessionId) return activeSessionId
    if (bridgeStatus === 'offline' || bridgeStatus === 'unauthorized') return null
    try {
      const created = await bridge.createSession({ model: model.trim() || undefined })
      setSessions((current) => upsertSession(current, created))
      setActiveSessionId(created.session_id)
      setBridgeStatus('online')
      return created.session_id
    } catch (caught) {
      if (handleUnauthorized(caught)) return null
      setBridgeStatus('offline')
      return null
    }
  }

  async function selectSession(sessionId: string) {
    setError('')
    setActiveSessionId(sessionId)
    setActiveTab('chat')
    try {
      const data = await bridge.getChat(sessionId)
      const filtered = data.messages.filter(
        (m): m is ChatMessage => m.role === 'user' || m.role === 'assistant',
      )
      setMessages(filtered)
      setSessions((current) => upsertSession(current, data.session))
      setBridgeStatus('online')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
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
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to delete conversation.')
    }
  }

  async function refreshNamespaces() {
    try {
      const list = await bridge.listNamespaces()
      setAvailableNamespaces(list.includes('engagement') ? list : ['engagement', ...list])
    } catch (caught) {
      handleUnauthorized(caught)
    }
  }

  async function refreshMemories(
    namespace = memoryNamespace,
    q = memoryQuery,
    agentId = memoryAgentFilter,
  ) {
    setMemoryBusy(true)
    setMemoryWarning('')
    try {
      const result = await bridge.listOrSearchMemories({
        namespace: namespace.trim() || 'engagement',
        q,
        agentId: agentId.trim() || undefined,
      })
      setMemories(result.memories)
      setMemorySearchMode(result.search_mode)
      setMemoryWarning(result.warning || '')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to load memories.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function saveMemory(
    text: string,
    options: { noticeKey?: string; source?: 'user' | 'assistant'; modelTag?: string } = {},
  ) {
    const clean = text.trim()
    if (!clean) return
    setMemoryBusy(true)
    setError('')
    try {
      if (bridgeStatus === 'unauthorized') {
        throw new Error('Session expired — sign in again to save memories.')
      }
      if (bridgeStatus === 'offline') {
        throw new Error('Bridge is offline — start api_gateway.py to save memories.')
      }
      const ns = memoryNamespace.trim() || 'engagement'
      await bridge.remember({
        text: clean,
        namespace: ns,
        source: options.source || 'user',
        model: options.modelTag,
      })
      setMemoryDraft('')
      setCustomNamespaceMode(false)
      if (!availableNamespaces.includes(ns)) {
        setAvailableNamespaces((current) => [...current, ns].sort())
      }
      if (options.noticeKey) {
        setSavedNoticeId(options.noticeKey)
        window.setTimeout(() => {
          setSavedNoticeId((current) => (current === options.noticeKey ? null : current))
        }, 1600)
      }
      if (activeTab === 'memories') {
        await refreshMemories(memoryNamespace, memoryQuery, memoryAgentFilter)
      }
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to save memory.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function refreshOperatorStatus() {
    try {
      await bridge.operatorStatus()
      setOperatorStatus('enabled')
      setOperatorError('')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      if (caught instanceof BridgeError && caught.status === 503) {
        setOperatorStatus('disabled')
        setOperatorError(caught.message)
      } else if (caught instanceof BridgeError && caught.status === 403) {
        setOperatorStatus('unauthorized')
      } else {
        setOperatorStatus('unknown')
      }
    }
  }

  function isImportantEntry(entry: MemoryEntry): boolean {
    const val = entry.metadata?.important
    if (typeof val === 'boolean') return val
    if (val == null) return false
    return ['1', 'true', 'yes', 'y'].includes(String(val).trim().toLowerCase())
  }

  function startEditMemory(entry: MemoryEntry) {
    setEditingMemoryId(entry.id)
    setEditingMemoryDraft(entry.document)
  }

  async function saveEditedMemory(entry: MemoryEntry) {
    const clean = editingMemoryDraft.trim()
    if (!clean) return
    const isProtected = isImportantEntry(entry)
    let force = false
    if (isProtected) {
      if (!window.confirm(`"${entry.id}" is marked important. Overwrite it as operator?`)) {
        return
      }
      force = true
    }
    setMemoryBusy(true)
    setError('')
    try {
      const updated = await bridge.operatorUpdateMemory(entry.id, {
        namespace: memoryNamespace.trim() || 'engagement',
        text: clean,
        force,
      })
      setMemories((current) => current.map((item) => (item.id === entry.id ? { ...item, ...updated } : item)))
      setEditingMemoryId(null)
      setEditingMemoryDraft('')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to update memory.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function toggleImportant(entry: MemoryEntry) {
    const next = !isImportantEntry(entry)
    setMemoryBusy(true)
    setError('')
    try {
      const updated = await bridge.operatorUpdateMemory(entry.id, {
        namespace: memoryNamespace.trim() || 'engagement',
        important: next,
      })
      setMemories((current) => current.map((item) => (item.id === entry.id ? { ...item, ...updated } : item)))
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to update protection flag.')
    } finally {
      setMemoryBusy(false)
    }
  }

  async function forgetMemory(entry: MemoryEntry) {
    setMemoryBusy(true)
    setError('')
    try {
      const ns = memoryNamespace.trim() || 'engagement'
      if (operatorStatus === 'enabled') {
        const isProtected = isImportantEntry(entry)
        let force = false
        if (isProtected) {
          if (!window.confirm(`"${entry.id}" is marked important. Delete it as operator?`)) {
            return
          }
          force = true
        }
        await bridge.operatorDeleteMemory(entry.id, { namespace: ns, force })
      } else {
        const owner =
          entry.metadata && typeof entry.metadata.agent_id === 'string'
            ? entry.metadata.agent_id
            : undefined
        await bridge.forget(entry.id, { namespace: ns, agentId: owner })
      }
      setMemories((current) => current.filter((item) => item.id !== entry.id))
    } catch (caught) {
      if (handleUnauthorized(caught)) return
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

    const modelTag = model.trim() || undefined
    const sessionId = await ensureSession()
    if (sessionId) {
      bridge
        .appendMessage(sessionId, 'user', content, modelTag)
        .then(({ message, session }) => {
          setSessions((current) => upsertSession(current, session))
          setMessages((current) =>
            current.map((item, idx) =>
              idx === conversation.length - 1 && !item.message_id ? message : item,
            ),
          )
        })
        .catch((caught) => {
          if (handleUnauthorized(caught)) return
          setBridgeStatus('offline')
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
          .appendMessage(sessionId, 'assistant', reply, modelTag)
          .then(({ session }) => {
            setSessions((current) => upsertSession(current, session))
          })
          .catch((caught) => {
            if (handleUnauthorized(caught)) return
            setBridgeStatus('offline')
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

  if (authState !== 'authenticated') {
    return (
      <div class="auth-gate">
        <div class="auth-card">
          <div class="brand auth-brand">
            <span class="brand-mark">DA</span>
            <span>
              <strong>daHARNESS</strong>
              <small>LOCAL CONTROL PLANE</small>
            </span>
          </div>

          {authState === 'loading' ? (
            <p class="auth-copy">Verifying session with bridge…</p>
          ) : authState === 'offline' ? (
            <>
              <h1 class="auth-title">Bridge offline</h1>
              <p class="auth-copy">
                daweb fails closed until it can verify your session with <code>api_gateway.py</code>.
              </p>
              <button class="memory-action-button primary auth-submit" onClick={() => void checkAuthStatus()}>
                Retry connection
              </button>
            </>
          ) : authState === 'unconfigured' ? (
            <>
              <h1 class="auth-title">Login not configured</h1>
              <p class="auth-copy">
                Set <code>DAWEB_PASSWORD</code> or <code>DAWEB_PASSWORD_HASH</code> (and optionally{' '}
                <code>DAWEB_USERNAME</code>, default <code>operator</code>) in your <code>.env</code>,
                then restart <code>api_gateway.py</code>.
              </p>
              <button class="memory-action-button primary auth-submit" onClick={() => void checkAuthStatus()}>
                Recheck status
              </button>
            </>
          ) : (
            <form
              class="auth-form"
              onSubmit={(event) => {
                event.preventDefault()
                void submitLogin()
              }}
            >
              <h1 class="auth-title">Sign in</h1>
              <p class="auth-copy">
                Session state is stored in an <code>HttpOnly</code> cookie across tabs. Operator
                controls unlock separately inside Settings.
              </p>

              {loginError && (
                <div class="error-banner" role="alert">
                  <span>{loginError}</span>
                  <button type="button" onClick={() => setLoginError('')} aria-label="Dismiss error">
                    ×
                  </button>
                </div>
              )}

              <label class="field-label" for="login-username">Username</label>
              <input
                id="login-username"
                class="field-input"
                type="text"
                value={loginUsername}
                onInput={(event) => setLoginUsername(event.currentTarget.value)}
                autocomplete="username"
              />

              <label class="field-label" for="login-password">Password</label>
              <input
                id="login-password"
                class="field-input"
                type="password"
                placeholder="DAWEB_PASSWORD"
                value={loginPassword}
                onInput={(event) => setLoginPassword(event.currentTarget.value)}
                autocomplete="current-password"
              />

              <button
                class="memory-action-button primary auth-submit"
                type="submit"
                disabled={loginBusy || !loginPassword}
              >
                {loginBusy ? 'Signing in…' : 'Sign in'}
              </button>
            </form>
          )}
        </div>
      </div>
    )
  }

  const activeSession = sessions.find((s) => s.session_id === activeSessionId) || null
  const tabLabel =
    activeTab === 'chat'
      ? activeSession?.title || 'Chat'
      : activeTab === 'memories'
        ? 'Memories'
        : 'Settings'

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
          <button
            class={`nav-item nav-button ${activeTab === 'settings' ? 'active' : ''}`}
            onClick={() => setActiveTab('settings')}
          >
            <span class="nav-icon" aria-hidden="true">⚙</span>
            <span>Settings</span>
            <span class="nav-tag">
              {operatorStatus === 'enabled' ? 'OP ON' : 'OP LOCK'}
            </span>
          </button>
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

        <section class="connection-panel repl-placeholder" aria-labelledby="repl-title">
          <div class="connection-heading">
            <div>
              <p class="section-label">KERNEL / REPL</p>
              <h2 id="repl-title">Console lane</h2>
            </div>
            <span class={`connection-indicator ${operatorStatus === 'enabled' ? 'configured' : ''}`} />
          </div>
          <p class="security-note">
            {operatorStatus === 'enabled'
              ? 'Operator session unlocked. Cell-based IPython console attaches here next.'
              : 'Locked. Unlock OPERATOR_API_KEY in Settings to enable the kernel & scope REPL.'}
          </p>
          {operatorStatus !== 'enabled' && (
            <button
              class="memory-action-button repl-unlock-button"
              type="button"
              onClick={() => setActiveTab('settings')}
            >
              Open Settings
            </button>
          )}
        </section>

        <div class="sidebar-footer">
          <span class={`footer-pulse ${bridgeStatus === 'online' ? 'online' : ''}`} />
          <span class="footer-label">
            {bridgeStatus === 'online'
              ? `Signed in · ${authUser || 'operator'}`
              : bridgeStatus === 'unauthorized'
                ? 'Session expired'
                : 'Bridge offline'}
          </span>
          <button class="signout-button" type="button" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </aside>

      <main class="main-panel">
        <header class="topbar">
          <div class="breadcrumb">
            <span>Workspace</span>
            <span class="breadcrumb-slash">/</span>
            <strong>{tabLabel}</strong>
          </div>
          <div class="topbar-status">
            <span class="status-lock" aria-hidden="true">◇</span>
            <span>
              {operatorStatus === 'enabled'
                ? 'Operator unlocked'
                : activeSession
                  ? `Session ${activeSession.session_id}`
                  : model.trim() || 'Configure model in Settings'}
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
                                onClick={() =>
                                  void saveMemory(message.content, {
                                    noticeKey,
                                    source: 'assistant',
                                    modelTag:
                                      (typeof message.metadata?.model === 'string'
                                        ? message.metadata.model
                                        : model.trim()) || undefined,
                                  })
                                }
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
                  placeholder={
                    baseUrl.trim() && model.trim()
                      ? 'Message your model...'
                      : 'Configure your model endpoint in Settings first...'
                  }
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
        ) : activeTab === 'memories' ? (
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
                  void refreshMemories(memoryNamespace, memoryQuery, memoryAgentFilter)
                }}
              >
                <input
                  class="field-input memory-query-input"
                  type="text"
                  placeholder="Search pool memories (semantic with keyword fallback)…"
                  value={memoryQuery}
                  onInput={(event) => setMemoryQuery(event.currentTarget.value)}
                />
                {customNamespaceMode ? (
                  <>
                    <input
                      class="field-input memory-ns-input"
                      type="text"
                      placeholder="new_namespace"
                      value={memoryNamespace}
                      onInput={(event) => setMemoryNamespace(event.currentTarget.value)}
                      aria-label="New memory namespace"
                    />
                    <button
                      class="memory-action-button"
                      type="button"
                      onClick={() => {
                        setCustomNamespaceMode(false)
                        const fallback = availableNamespaces[0] || 'engagement'
                        setMemoryNamespace(fallback)
                        void refreshMemories(fallback, memoryQuery, memoryAgentFilter)
                      }}
                    >
                      Cancel
                    </button>
                  </>
                ) : (
                  <select
                    class="field-input memory-ns-input"
                    value={availableNamespaces.includes(memoryNamespace) ? memoryNamespace : 'engagement'}
                    onChange={(event) => {
                      const val = event.currentTarget.value
                      if (val === '__new__') {
                        setCustomNamespaceMode(true)
                        setMemoryNamespace('')
                        return
                      }
                      setMemoryNamespace(val)
                      void refreshMemories(val, memoryQuery, memoryAgentFilter)
                    }}
                    aria-label="Memory namespace"
                  >
                    {availableNamespaces.map((ns) => (
                      <option value={ns} key={ns}>
                        {ns}
                      </option>
                    ))}
                    <option value="__new__">+ New namespace…</option>
                  </select>
                )}
                <input
                  class="field-input memory-ns-input"
                  type="text"
                  placeholder="owner (all)"
                  value={memoryAgentFilter}
                  onInput={(event) => setMemoryAgentFilter(event.currentTarget.value)}
                  aria-label="Filter by agent id"
                />
                <button class="memory-action-button" type="submit" disabled={memoryBusy || bridgeStatus !== 'online'}>
                  Search
                </button>
              </form>
              <p class="memory-meta">
                {memorySearchMode ? (
                  <>
                    Mode: <code>{memorySearchMode}</code>
                    {memoryWarning ? ` · ${memoryWarning}` : ''}
                    {' · '}
                  </>
                ) : null}
                Operator:{' '}
                <code>
                  {operatorStatus === 'enabled'
                    ? 'unlocked'
                    : operatorStatus === 'disabled'
                      ? 'key unset (503)'
                      : operatorStatus === 'unauthorized'
                        ? 'locked (unlock in Settings)'
                        : 'checking'}
                </code>
              </p>
            </div>

            <form
              class="memory-add-form"
              onSubmit={(event) => {
                event.preventDefault()
                void saveMemory(memoryDraft, { source: 'user' })
              }}
            >
              <textarea
                class="field-input"
                rows={2}
                placeholder="Add to the shared pool (user notes omit agent_id)…"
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
                Bridge is offline. Start api_gateway.py to browse or store memories.
              </p>
            ) : memories.length === 0 ? (
              <p class="memory-empty">No memories found in namespace “{memoryNamespace}”.</p>
            ) : (
              <ul class="memory-list">
                {memories.map((entry) => {
                  const owner =
                    entry.metadata && typeof entry.metadata.agent_id === 'string'
                      ? entry.metadata.agent_id
                      : 'pool'
                  const isProtected = isImportantEntry(entry)
                  const isEditing = editingMemoryId === entry.id
                  return (
                    <li class="memory-card" key={entry.id}>
                      <div class="memory-card-head">
                        <span class="memory-id">{entry.id}</span>
                        <span class="memory-owner">{owner}</span>
                        {isProtected && <span class="memory-protected">important</span>}
                        {typeof entry.distance === 'number' && (
                          <span class="memory-distance">dist {entry.distance.toFixed(3)}</span>
                        )}
                        <div class="memory-card-actions">
                          {operatorStatus === 'enabled' && (
                            <>
                              <button
                                class="remember-button"
                                onClick={() => void toggleImportant(entry)}
                                disabled={memoryBusy}
                              >
                                {isProtected ? 'Unprotect' : 'Protect'}
                              </button>
                              <button
                                class="remember-button"
                                onClick={() =>
                                  isEditing ? setEditingMemoryId(null) : startEditMemory(entry)
                                }
                                disabled={memoryBusy}
                              >
                                {isEditing ? 'Cancel' : 'Edit'}
                              </button>
                            </>
                          )}
                          <button
                            class="session-delete"
                            onClick={() => void forgetMemory(entry)}
                            disabled={memoryBusy}
                            aria-label={`Delete memory ${entry.id}`}
                            title="Delete memory"
                          >
                            ×
                          </button>
                        </div>
                      </div>
                      {isEditing ? (
                        <div class="memory-edit-form">
                          <textarea
                            class="field-input"
                            rows={3}
                            value={editingMemoryDraft}
                            onInput={(event) => setEditingMemoryDraft(event.currentTarget.value)}
                          />
                          <button
                            class="memory-action-button primary"
                            onClick={() => void saveEditedMemory(entry)}
                            disabled={memoryBusy || !editingMemoryDraft.trim()}
                          >
                            Save
                          </button>
                        </div>
                      ) : (
                        <p class="memory-doc">{entry.document}</p>
                      )}
                    </li>
                  )
                })}
              </ul>
            )}
          </section>
        ) : (
          <section class="settings-panel">
            <div class="settings-card">
              <div class="connection-heading">
                <div>
                  <p class="section-label">OPERATOR ACCESS</p>
                  <h2>Elevated controls</h2>
                </div>
                <span class={`connection-indicator ${operatorStatus === 'enabled' ? 'configured' : ''}`} />
              </div>

              <p class="settings-copy">
                Status:{' '}
                <code>
                  {operatorStatus === 'enabled'
                    ? 'unlocked (HttpOnly cookie)'
                    : operatorStatus === 'disabled'
                      ? 'disabled (OPERATOR_API_KEY unset or equals GATEWAY_API_KEY)'
                      : 'locked'}
                </code>
              </p>

              {operatorError && (
                <div class="error-banner" role="alert">
                  <span>{operatorError}</span>
                  <button type="button" onClick={() => setOperatorError('')} aria-label="Dismiss error">
                    ×
                  </button>
                </div>
              )}
              {operatorMessage && <p class="settings-notice">{operatorMessage}</p>}

              {operatorStatus === 'enabled' ? (
                <button
                  class="memory-action-button"
                  type="button"
                  disabled={operatorBusy}
                  onClick={() => void lockOperator()}
                >
                  {operatorBusy ? 'Locking…' : 'Lock operator session'}
                </button>
              ) : (
                <form
                  class="operator-unlock-form"
                  onSubmit={(event) => {
                    event.preventDefault()
                    void unlockOperator()
                  }}
                >
                  <label class="field-label" for="operator-key-input">OPERATOR_API_KEY</label>
                  <input
                    id="operator-key-input"
                    class="field-input"
                    type="password"
                    placeholder="Enter OPERATOR_API_KEY to unlock"
                    value={operatorKeyInput}
                    onInput={(event) => setOperatorKeyInput(event.currentTarget.value)}
                    autocomplete="new-password"
                    disabled={operatorStatus === 'disabled' || operatorBusy}
                  />
                  <button
                    class="memory-action-button primary"
                    type="submit"
                    disabled={operatorStatus === 'disabled' || operatorBusy || !operatorKeyInput.trim()}
                  >
                    {operatorBusy ? 'Verifying…' : 'Unlock'}
                  </button>
                </form>
              )}
              <p class="security-note">
                Verified server-side against <code>OPERATOR_API_KEY</code> and never stored in browser
                storage. Logging out revokes this session too.
              </p>
            </div>

            <div class="settings-card">
              <div class="connection-heading">
                <div>
                  <p class="section-label">MODEL CONNECTION</p>
                  <h2>OpenAI-compatible</h2>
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
              <p class="field-hint">
                Saved in this browser across tabs and reloads. The chat endpoint path is added automatically.
              </p>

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
                Kept in memory only until the backend chat proxy takes over completions.
              </p>
            </div>

            <div class="settings-card settings-card-muted">
              <div class="connection-heading">
                <div>
                  <p class="section-label">TOOL REGISTRY &amp; SCOPE</p>
                  <h2>Next controls</h2>
                </div>
                <span class="coming-soon">PLANNED</span>
              </div>
              <p class="settings-copy">
                Tool disabling, armed scope rules, and embed endpoint overrides mount here once
                connected to <code>/operator/scope</code> and runtime config.
              </p>
            </div>
          </section>
        )}
      </main>
    </div>
  )
}
