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
  role: 'user' | 'assistant' | 'tool'
  content: string
  metadata?: Record<string, unknown>
  created_at?: number
  seq?: number
}

export type StreamEvent =
  | { type: 'session'; session: ChatSession }
  | { type: 'user_message'; message: ChatMessage }
  | { type: 'assistant_tool_intent'; message: ChatMessage }
  | { type: 'thinking_delta'; turn_key?: string; step?: number; text: string }
  | { type: 'content_delta'; turn_key?: string; step?: number; text: string }
  | {
      type: 'thinking_message'
      turn_key?: string
      step?: number
      message_id?: string | null
      reasoning: string
      narration?: string
    }
  | {
      type: 'codemode_start'
      call_id: string
      cell_id: string
      code: string
      scope_mode: CodemodeScopeMode
    }
  | { type: 'tool_call'; id: string; name: string; arguments: unknown }
  | {
      type: 'tool_result'
      id: string
      name: string
      result: unknown
      is_error: boolean
      message?: ChatMessage | null
    }
  | { type: 'assistant_message'; message: ChatMessage | null; content: string }
  | { type: 'error'; message: string }
  | { type: 'done' }

export type RuntimeConfigView = {
  embed_url: string
  embed_model: string
  embed_api_key_set: boolean
  embed_url_effective: string
  embed_model_effective: string
  embed_api_key_effective: boolean
  embed_from_override: boolean
  model_base_url: string
  model_name: string
  model_api_key_set: boolean
  system_prompt: string
  reindex_recommended?: boolean
  env_defaults: {
    embed_url: string
    embed_model: string
    embed_api_key_set: boolean
  }
}

export type RegistryToolItem = {
  tool_id: string
  description: string
  transport: string
  disabled: boolean
  matched_prefix: string | null
}

export type ScopeStatusView = {
  armed: boolean
  handle?: string
  platform?: string
  strict?: boolean
  ip_boundary?: boolean
  allowlist?: Record<string, string>
  blessed_hosts?: Record<string, string>
  allowlist_size?: number
  blessed_hosts_size?: number
  disabled_tools: string[]
  disabled_count: number
  [key: string]: unknown
}

export type ReindexResult = {
  ok: boolean
  discovered: number
  reindexed: number
  skipped: number
  embed_url: string
  embed_model: string
}

export type ConsoleCliResult = {
  ok: boolean
  command: string
  stdout: string
  stderr: string
  duration_ms: number
}

export type ConsoleCompletionItem = {
  text: string
  display: string
  meta: string
  start_position: number
}

export type KernelStatus = {
  running: boolean
  pid: number | null
  uptime_s: number | null
  execution_count: number
}

export type KernelExecuteResult = {
  ok: boolean
  execution_count: number
  stdout: string
  stderr: string
  result: string
  error: {
    ename: string
    evalue: string
    traceback: string[]
  } | null
  duration_ms: number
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
  auth_mode?: 'tiered' | 'unified'
  auth_enabled: boolean
  authenticated: boolean
  username: string | null
  operator_enabled: boolean
  operator_error: string | null
  operator_unlocked: boolean
}

export type EngagementStatusView = {
  armed: boolean
  current: Record<string, unknown> | null
  db: {
    connected?: boolean
    reason?: string
    [key: string]: unknown
  }
  filter_slug: string | null
  history: Array<Record<string, unknown>>
  history_error: string | null
}

export type FindingItem = {
  id: string
  title: string
  severity: string
  cwe?: string | null
  asset: string
  evidence?: Record<string, string>
  repro?: string[]
  tool_chain?: string[]
  memory_ref?: string | null
  ts: string
  status: string
  superseded_by?: string | null
  closed_by?: string | null
  closed_reason?: string | null
  closed_ts?: string | null
}

export type FindingsResponse = {
  findings: FindingItem[]
  total: number
  open_count: number
  returned: number
  error?: string
}

export type UnknownItem = {
  id: string
  question: string
  domain: string
  asset: string
  context: string
  opened_by: string
  resolution: string
  resolved_by: string
  status: string
  ts: string
  closed_ts: string
}

export type UnknownsResponse = {
  unknowns: UnknownItem[]
  total: number
  open_count: number
  returned: number
  error?: string
}

export type JobItem = {
  job_id: string
  agent_id: string
  tool: string
  status: 'running' | 'done' | string
  started: number
  timed_out: boolean
  log_file: string
}

export type JobsResponse = {
  jobs: JobItem[]
  stats: {
    total: number
    running: number
    db?: string
    jobs_dir?: string
  }
  returned: number
  error?: string
}

export type CodemodeScopeMode = 'pure' | 'scratch-only' | 'target-touching'

export type CodemodeExecuteRequest = {
  code: string
  agent_id?: string
  chat_id?: string
  turn_key?: string
  cell_id?: string
  scope_mode?: CodemodeScopeMode
  timeout_ms?: number
  max_output_tokens?: number
  memory_limit_mb?: number
  interrupt_budget?: number
}

export type CodemodeExecuteResponse = {
  cell_id: string
  scope_mode: CodemodeScopeMode
  status: 'ok' | 'error'
  value: unknown
  outputs: string[]
  console: Array<{ level: string; text: string }>
  truncated: boolean
  error: Record<string, unknown> | null
  tool_calls: number
  wall_ms: number
  events_count: number
  identity?: {
    agent_id: string
    provenance: string
  }
}

export type CodemodeCellEvent =
  | { id: number; type: 'output'; kind: 'text' | 'console'; level?: string; text: string }
  | { id: number; type: 'tool_call'; call_id: string; name: string; arguments: unknown }
  | { id: number; type: 'tool_result'; call_id: string; name: string; result: unknown; is_error: boolean }
  | { id: number; type: 'error'; message: string; error?: unknown }
  | { id: number; type: 'done'; status: 'ok' | 'error' }

export type CodemodeStats = {
  max_workers: number
  active_cells: number
  queued_cells: number
  supervisor_alive: boolean
  stored_logs: number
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
    ): Promise<{
      authenticated: boolean
      username: string
      expires_in: number
      auth_mode?: 'tiered' | 'unified'
      operator_unlocked?: boolean
    }> {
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

    async streamCompletion(
      sessionId: string,
      options: {
        text: string
        baseUrl?: string
        model?: string
        apiKey?: string
        useTools?: boolean
        signal?: AbortSignal
      },
      onEvent: (event: StreamEvent) => void,
    ): Promise<void> {
      const body: Record<string, unknown> = {
        text: options.text,
        use_tools: options.useTools !== false,
      }
      if (options.baseUrl?.trim()) body.base_url = options.baseUrl.trim()
      if (options.model?.trim()) body.model = options.model.trim()
      if (options.apiKey?.trim()) body.api_key = options.apiKey.trim()

      const response = await fetch(`${base}/sessions/${encodeURIComponent(sessionId)}/complete`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: options.signal,
      })

      if (!response.ok) {
        const text = await response.text()
        let detail = text || `Completion request failed (${response.status}).`
        try {
          const data = JSON.parse(text) as { detail?: string }
          if (typeof data.detail === 'string') detail = data.detail
        } catch {
          // Keep raw text fallback.
        }
        throw new BridgeError(detail, response.status)
      }

      if (!response.body) {
        throw new Error('Bridge returned an empty event stream.')
      }

      const reader = response.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        // TODO: handle CRLF (\r\n\r\n) frame separators if a reverse proxy normalizes SSE newlines.
        const parts = buffer.split('\n\n')
        buffer = parts.pop() || ''
        for (const chunk of parts) {
          for (const line of chunk.split('\n')) {
            const trimmed = line.trim()
            if (!trimmed.startsWith('data:')) continue
            const rawJson = trimmed.slice(5).trim()
            if (!rawJson) continue
            try {
              onEvent(JSON.parse(rawJson) as StreamEvent)
            } catch {
              // Ignore malformed SSE frame.
            }
          }
        }
      }
    },

    async getOperatorConfig(): Promise<RuntimeConfigView> {
      return requestJson<RuntimeConfigView>(`${base}/operator/config`)
    },

    async patchOperatorConfig(
      patch: Partial<{
        embed_url: string | null
        embed_model: string | null
        embed_api_key: string | null
        model_base_url: string | null
        model_name: string | null
        model_api_key: string | null
        system_prompt: string | null
      }>,
    ): Promise<RuntimeConfigView> {
      return requestJson<RuntimeConfigView>(`${base}/operator/config`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      })
    },

    async reindexRegistry(force = true): Promise<ReindexResult> {
      return requestJson<ReindexResult>(
        `${base}/operator/registry/reindex?force=${force ? 'true' : 'false'}`,
        { method: 'POST' },
      )
    },

    async listRegistryTools(): Promise<{ tools: RegistryToolItem[]; count: number }> {
      return requestJson<{ tools: RegistryToolItem[]; count: number }>(`${base}/operator/tools`)
    },

    async getScopeStatus(): Promise<ScopeStatusView> {
      return requestJson<ScopeStatusView>(`${base}/operator/scope`)
    },

    async getEngagement(
      options: { slug?: string; all?: boolean; limit?: number } = {},
    ): Promise<EngagementStatusView> {
      const params = new URLSearchParams()
      if (options.slug?.trim()) params.set('slug', options.slug.trim())
      if (options.all) params.set('all', 'true')
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<EngagementStatusView>(`${base}/operator/engagement${qs ? `?${qs}` : ''}`)
    },

    async getFindings(
      options: { includeClosed?: boolean; severity?: string; asset?: string; limit?: number } = {},
    ): Promise<FindingsResponse> {
      const params = new URLSearchParams()
      if (options.includeClosed !== undefined) {
        params.set('include_closed', options.includeClosed ? 'true' : 'false')
      }
      if (options.severity?.trim()) params.set('severity', options.severity.trim())
      if (options.asset?.trim()) params.set('asset', options.asset.trim())
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<FindingsResponse>(`${base}/operator/findings${qs ? `?${qs}` : ''}`)
    },

    async getUnknowns(
      options: { includeClosed?: boolean; domain?: string; asset?: string; limit?: number } = {},
    ): Promise<UnknownsResponse> {
      const params = new URLSearchParams()
      if (options.includeClosed !== undefined) {
        params.set('include_closed', options.includeClosed ? 'true' : 'false')
      }
      if (options.domain?.trim()) params.set('domain', options.domain.trim())
      if (options.asset?.trim()) params.set('asset', options.asset.trim())
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<UnknownsResponse>(`${base}/operator/unknowns${qs ? `?${qs}` : ''}`)
    },

    async getJobs(
      options: { agentId?: string; limit?: number } = {},
    ): Promise<JobsResponse> {
      const params = new URLSearchParams()
      if (options.agentId?.trim()) params.set('agent_id', options.agentId.trim())
      if (options.limit) params.set('limit', String(options.limit))
      const qs = params.toString()
      return requestJson<JobsResponse>(`${base}/operator/jobs${qs ? `?${qs}` : ''}`)
    },

    async armScope(options: {
      handle: string
      platform?: string
      strict?: boolean
      ipBoundary?: boolean
    }): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/arm`, {
        method: 'POST',
        body: JSON.stringify({
          handle: options.handle,
          platform: options.platform || 'h1',
          strict: options.strict !== false,
          ip_boundary: Boolean(options.ipBoundary),
        }),
      })
    },

    async disarmScope(): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/disarm`, { method: 'POST' })
    },

    async addScopeIp(ip: string, hostname = ''): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/ip`, {
        method: 'POST',
        body: JSON.stringify({ ip, hostname }),
      })
    },

    async removeScopeIp(ip: string): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/ip?ip=${encodeURIComponent(ip)}`, {
        method: 'DELETE',
      })
    },

    async disableToolPrefixes(prefixes: string[], force = false): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/disable`, {
        method: 'POST',
        body: JSON.stringify({ prefixes, force }),
      })
    },

    async enableToolPrefixes(prefixes: string[]): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/scope/enable`, {
        method: 'POST',
        body: JSON.stringify({ prefixes }),
      })
    },

    async runConsoleCli(line: string): Promise<ConsoleCliResult> {
      return requestJson<ConsoleCliResult>(`${base}/operator/console/cli`, {
        method: 'POST',
        body: JSON.stringify({ line }),
      })
    },

    async consoleComplete(
      text: string,
      cursor?: number,
    ): Promise<{ completions: ConsoleCompletionItem[] }> {
      return requestJson<{ completions: ConsoleCompletionItem[] }>(
        `${base}/operator/console/complete`,
        {
          method: 'POST',
          body: JSON.stringify({ text, cursor }),
        },
      )
    },

    async kernelStatus(): Promise<KernelStatus> {
      return requestJson<KernelStatus>(`${base}/operator/console/kernel/status`)
    },

    async kernelStart(): Promise<KernelStatus> {
      return requestJson<KernelStatus>(`${base}/operator/console/kernel/start`, {
        method: 'POST',
      })
    },

    async kernelExecute(code: string, timeout = 120): Promise<KernelExecuteResult> {
      return requestJson<KernelExecuteResult>(`${base}/operator/console/kernel/execute`, {
        method: 'POST',
        body: JSON.stringify({ code, timeout }),
      })
    },

    async kernelInterrupt(): Promise<Record<string, unknown>> {
      return requestJson(`${base}/operator/console/kernel/interrupt`, {
        method: 'POST',
      })
    },

    async kernelRestart(): Promise<KernelStatus> {
      return requestJson<KernelStatus>(`${base}/operator/console/kernel/restart`, {
        method: 'POST',
      })
    },

    async kernelStop(): Promise<KernelStatus> {
      return requestJson<KernelStatus>(`${base}/operator/console/kernel/stop`, {
        method: 'POST',
      })
    },

    async executeCodemode(req: CodemodeExecuteRequest): Promise<CodemodeExecuteResponse> {
      const headers: Record<string, string> = {}
      if (req.agent_id?.trim()) headers['X-Daharness-Agent-Id'] = req.agent_id.trim()
      if (req.chat_id?.trim()) headers['X-Daharness-Chat-Id'] = req.chat_id.trim()
      if (req.turn_key?.trim()) headers['X-Daharness-Turn-Key'] = req.turn_key.trim()
      if (req.cell_id?.trim()) headers['X-Daharness-Cell-Id'] = req.cell_id.trim()
      return requestJson<CodemodeExecuteResponse>(`${base}/codemode/execute`, {
        method: 'POST',
        headers,
        body: JSON.stringify(req),
      })
    },

    async streamCodemodeEvents(
      cellId: string,
      onEvent: (event: CodemodeCellEvent) => void,
      options: {
        offset?: number
        lastEventId?: number
        agentId?: string
        signal?: AbortSignal
      } = {},
    ): Promise<number> {
      const params = new URLSearchParams()
      if (options.offset && options.offset > 0) params.set('offset', String(options.offset))
      if (options.agentId?.trim()) params.set('agent_id', options.agentId.trim())
      const qs = params.toString()

      const headers: Record<string, string> = {}
      if (options.agentId?.trim()) headers['X-Daharness-Agent-Id'] = options.agentId.trim()
      if (options.lastEventId !== undefined) headers['Last-Event-ID'] = String(options.lastEventId)

      const response = await fetch(
        `${base}/codemode/cells/${encodeURIComponent(cellId)}/events${qs ? `?${qs}` : ''}`,
        {
          method: 'GET',
          credentials: 'same-origin',
          headers,
          signal: options.signal,
        },
      )

      if (!response.ok) {
        const text = await response.text()
        let detail = text || `Codemode event stream failed (${response.status}).`
        try {
          const data = JSON.parse(text) as { detail?: string }
          if (typeof data.detail === 'string') detail = data.detail
        } catch {
          // Keep raw text fallback.
        }
        throw new BridgeError(detail, response.status)
      }

      if (!response.body) {
        throw new Error('Bridge returned an empty codemode event stream.')
      }

      const reader = response.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''
      let lastId = options.lastEventId ?? options.offset ?? 0

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        // TODO: handle CRLF (\r\n\r\n) frame separators if a reverse proxy normalizes SSE newlines.
        const parts = buffer.split('\n\n')
        buffer = parts.pop() || ''
        for (const chunk of parts) {
          for (const line of chunk.split('\n')) {
            const trimmed = line.trim()
            if (trimmed.startsWith('id:')) {
              const parsedId = Number.parseInt(trimmed.slice(3).trim(), 10)
              if (Number.isFinite(parsedId)) lastId = parsedId
              continue
            }
            if (!trimmed.startsWith('data:')) continue
            const rawJson = trimmed.slice(5).trim()
            if (!rawJson) continue
            try {
              const ev = JSON.parse(rawJson) as CodemodeCellEvent
              if (typeof ev.id === 'number') lastId = ev.id
              onEvent(ev)
            } catch {
              // Ignore malformed SSE frame.
            }
          }
        }
      }
      return lastId
    },

    async cancelCodemodeCell(
      cellId: string,
      agentId?: string,
    ): Promise<{ cell_id: string; cancelled: boolean }> {
      const headers: Record<string, string> = {}
      if (agentId?.trim()) headers['X-Daharness-Agent-Id'] = agentId.trim()
      return requestJson<{ cell_id: string; cancelled: boolean }>(
        `${base}/codemode/cells/${encodeURIComponent(cellId)}/cancel`,
        {
          method: 'POST',
          headers,
        },
      )
    },

    async codemodeStats(): Promise<CodemodeStats> {
      return requestJson<CodemodeStats>(`${base}/codemode/stats`)
    },
  }
}

export const bridge = createBridgeClient()
