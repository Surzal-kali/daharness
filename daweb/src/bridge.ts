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
  session_id: string
  namespace: string
  search_mode: 'list' | 'keyword' | 'semantic' | 'keyword_fallback'
  warning?: string
  memories: MemoryEntry[]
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

    async createSession(title?: string): Promise<ChatSession> {
      return requestJson<ChatSession>(`${base}/sessions`, {
        method: 'POST',
        body: JSON.stringify(title ? { title } : {}),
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
    ): Promise<{ message: ChatMessage; session: ChatSession }> {
      return requestJson<{ message: ChatMessage; session: ChatSession }>(
        `${base}/sessions/${encodeURIComponent(sessionId)}/chat`,
        {
          method: 'POST',
          body: JSON.stringify({ role, content }),
        },
      )
    },

    async listOrSearchMemories(
      sessionId: string,
      options: { namespace?: string; q?: string; includeShared?: boolean; limit?: number } = {},
    ): Promise<MemoryQueryResponse> {
      const params = new URLSearchParams()
      if (options.namespace) params.set('namespace', options.namespace)
      if (options.q?.trim()) params.set('q', options.q.trim())
      if (options.includeShared) params.set('include_shared', 'true')
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<MemoryQueryResponse>(
        `${base}/sessions/${encodeURIComponent(sessionId)}/memories${qs ? `?${qs}` : ''}`,
      )
    },

    async remember(
      sessionId: string,
      text: string,
      namespace = 'chat',
      important = false,
    ): Promise<MemoryEntry> {
      return requestJson<MemoryEntry>(
        `${base}/sessions/${encodeURIComponent(sessionId)}/memories`,
        {
          method: 'POST',
          body: JSON.stringify({ text, namespace, important }),
        },
      )
    },

    async forget(sessionId: string, memoryId: string, namespace = 'chat'): Promise<void> {
      const params = new URLSearchParams({ namespace })
      await requestJson(
        `${base}/sessions/${encodeURIComponent(sessionId)}/memories/${encodeURIComponent(memoryId)}?${params}`,
        { method: 'DELETE' },
      )
    },
  }
}

export const bridge = createBridgeClient()
