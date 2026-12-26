export type ChatRole = 'system' | 'user' | 'assistant' | 'tool'

export type ChatSession = {
  session_id: string
  title: string
  agent_id: string
  metadata: Record<string, unknown>
  archived: boolean
  created_at: number
  updated_at: number
  message_count?: number
}

export type ChatMessage = {
  message_id?: string
  session_id?: string
  role: 'user' | 'assistant'
  content: string
  metadata?: Record<string, unknown>
  created_at?: number
  seq?: number
}

export type MemoryEntry = {
  id: string
  document: string
  metadata?: Record<string, unknown>
  distance?: number | null
}

export type MemoryQueryResponse = {
  namespace: string
  session_id: string | null
  agent_id: string | null
  search_mode: 'list' | 'keyword' | 'semantic' | 'keyword_fallback'
  warning?: string
  memories: MemoryEntry[]
}

export type AuthStatus = {
  auth_enabled: boolean
  authenticated: boolean
  username: string | null
  operator_enabled: boolean
  operator_error: string | null
  operator_unlocked: boolean
}

export class BridgeError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'BridgeError'
    this.status = status
  }
}

const DEFAULT_BRIDGE_BASE = '/bridge'

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  })

  const text = await response.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = null
    }
  }

  if (!response.ok) {
    const detail =
      typeof data === 'object' && data !== null && 'detail' in data && typeof data.detail === 'string'
        ? data.detail
        : text || `Bridge request failed (${response.status}).`
    throw new BridgeError(detail, response.status)
  }

  return data as T
}

export function createBridgeClient(baseUrl = DEFAULT_BRIDGE_BASE) {
  const base = baseUrl.replace(/\/+$/, '')

  return {
    async listSessions(limit = 50): Promise<ChatSession[]> {
      const data = await requestJson<{ sessions: ChatSession[] }>(
        `${base}/sessions?limit=${encodeURIComponent(String(limit))}`,
      )
      return data.sessions
    },

    async createSession(options: { title?: string; model?: string } = {}): Promise<ChatSession> {
      const body: Record<string, string> = {}
      if (options.title?.trim()) body.title = options.title.trim()
      if (options.model?.trim()) body.model = options.model.trim()
      return requestJson<ChatSession>(`${base}/sessions`, {
        method: 'POST',
        body: JSON.stringify(body),
      })
    },

    async deleteSession(sessionId: string): Promise<void> {
      await requestJson(`${base}/sessions/${encodeURIComponent(sessionId)}`, {
        method: 'DELETE',
      })
    },

    async getChat(sessionId: string): Promise<{ session: ChatSession; messages: ChatMessage[] }> {
      return requestJson<{ session: ChatSession; messages: ChatMessage[] }>(
        `${base}/sessions/${encodeURIComponent(sessionId)}/chat`,
      )
    },

    async appendMessage(
      sessionId: string,
      role: ChatRole,
      content: string,
      model?: string,
    ): Promise<{ message: ChatMessage; session: ChatSession }> {
      const body: Record<string, string> = { role, content }
      if (model?.trim()) body.model = model.trim()
      return requestJson<{ message: ChatMessage; session: ChatSession }>(
        `${base}/sessions/${encodeURIComponent(sessionId)}/chat`,
        {
          method: 'POST',
          body: JSON.stringify(body),
        },
      )
    },

    async listNamespaces(): Promise<string[]> {
      const data = await requestJson<{ namespaces: string[] }>(`${base}/memories/namespaces`)
      return data.namespaces
    },

    async listOrSearchMemories(
      options: {
        namespace?: string
        q?: string
        agentId?: string
        sessionId?: string
        limit?: number
      } = {},
    ): Promise<MemoryQueryResponse> {
      const params = new URLSearchParams()
      if (options.namespace) params.set('namespace', options.namespace)
      if (options.q?.trim()) params.set('q', options.q.trim())
      if (options.agentId?.trim()) params.set('agent_id', options.agentId.trim())
      if (options.sessionId?.trim()) params.set('session_id', options.sessionId.trim())
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<MemoryQueryResponse>(`${base}/memories${qs ? `?${qs}` : ''}`)
    },

    async remember(options: {
      text: string
      namespace?: string
      model?: string
      source?: 'user' | 'assistant' | 'tool' | 'operator'
      important?: boolean
    }): Promise<MemoryEntry> {
      const body: Record<string, unknown> = {
        text: options.text,
        namespace: options.namespace || 'engagement',
        source: options.source || 'user',
        important: Boolean(options.important),
      }
      if (options.model?.trim()) body.model = options.model.trim()
      return requestJson<MemoryEntry>(`${base}/memories`, {
        method: 'POST',
        body: JSON.stringify(body),
      })
    },

    async forget(
      memoryId: string,
      options: { namespace?: string; agentId?: string; model?: string } = {},
    ): Promise<void> {
      const params = new URLSearchParams({ namespace: options.namespace || 'engagement' })
      if (options.agentId?.trim()) params.set('agent_id', options.agentId.trim())
      if (options.model?.trim()) params.set('model', options.model.trim())
      await requestJson(`${base}/memories/${encodeURIComponent(memoryId)}?${params}`, {
        method: 'DELETE',
      })
    },

    async authStatus(): Promise<AuthStatus> {
      return requestJson<AuthStatus>(`${base}/auth/status`)
    },

    async login(
      username: string,
      password: string,
    ): Promise<{ authenticated: boolean; username: string; expires_in: number }> {
      return requestJson(`${base}/auth/login`, {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      })
    },

    async logout(): Promise<{ authenticated: boolean }> {
      return requestJson(`${base}/auth/logout`, {
        method: 'POST',
      })
    },

    async unlockOperator(key: string): Promise<{ unlocked: boolean; expires_in: number }> {
      return requestJson(`${base}/operator/unlock`, {
        method: 'POST',
        body: JSON.stringify({ key }),
      })
    },

    async lockOperator(): Promise<{ unlocked: boolean }> {
      return requestJson(`${base}/operator/lock`, {
        method: 'POST',
      })
    },

    async operatorStatus(): Promise<{ enabled: boolean; unlocked?: boolean }> {
      return requestJson<{ enabled: boolean; unlocked?: boolean }>(`${base}/operator/status`)
    },

    async operatorUpdateMemory(
      memoryId: string,
      options: { namespace?: string; text?: string; important?: boolean; force?: boolean },
    ): Promise<MemoryEntry> {
      const body: Record<string, unknown> = {
        namespace: options.namespace || 'engagement',
        force: Boolean(options.force),
      }
      if (options.text !== undefined) body.text = options.text
      if (options.important !== undefined) body.important = options.important
      return requestJson<MemoryEntry>(
        `${base}/operator/memories/${encodeURIComponent(memoryId)}`,
        {
          method: 'PATCH',
          body: JSON.stringify(body),
        },
      )
    },

    async operatorDeleteMemory(
      memoryId: string,
      options: { namespace?: string; force?: boolean } = {},
    ): Promise<void> {
      const params = new URLSearchParams({
        namespace: options.namespace || 'engagement',
        force: options.force ? 'true' : 'false',
      })
      await requestJson(
        `${base}/operator/memories/${encodeURIComponent(memoryId)}?${params}`,
        { method: 'DELETE' },
      )
    },
  }
}

export const bridge = createBridgeClient()
