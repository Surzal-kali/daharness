import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import './app.css'
import { ConsoleLane } from './ConsoleLane.tsx'
import {
  bridge,
  BridgeError,
  type ChatMessage,
  type ChatSession,
  type CodemodeCellEvent,
  type CodemodeScopeMode,
  type CodemodeStats,
  type EngagementStatusView,
  type FindingsResponse,
  type JobsResponse,
  type MemoryEntry,
  type RegistryToolItem,
  type RuntimeConfigView,
  type ScopeStatusView,
  type StreamEvent,
  type UnknownsResponse,
} from './bridge.ts'
import { AuthGate, type AuthGateState } from './components/AuthGate.tsx'
import { ChatPane, type InlineLinkChip } from './components/ChatPane.tsx'
import { MemoriesView } from './components/MemoriesView.tsx'
import { SettingsView } from './components/SettingsView.tsx'
import { SidebarRail, type ViewTab } from './components/SidebarRail.tsx'
import { StatusView } from './components/StatusView.tsx'
import { ThinkingPane, type ThinkingEntry } from './components/ThinkingPane.tsx'
import { ToolsQuickJSPane, type ToolFeedItem } from './components/ToolsQuickJSPane.tsx'

type PaneId = 'thinking' | 'tools' | 'console' | 'chat'

const ENDPOINT_STORAGE_KEY = 'daweb.endpointSettings.v1'
const LAYOUT_STORAGE_KEY = 'daweb.tuiLayout.v1'

const SUGGESTIONS = [
  'Check tool registry for HTTP recon modules using quickjs',
  'Summarize my current setup and armed scope',
  'Show what you can batch inside a scratch-only QuickJS cell',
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

function loadSavedLayout(): { splitX: number; splitY: number; railCollapsed: boolean } {
  try {
    const raw = window.localStorage.getItem(LAYOUT_STORAGE_KEY)
    if (!raw) return { splitX: 48, splitY: 48, railCollapsed: false }
    const p = JSON.parse(raw) as { splitX?: unknown; splitY?: unknown; railCollapsed?: unknown }
    const sx = typeof p.splitX === 'number' && p.splitX >= 22 && p.splitX <= 78 ? p.splitX : 48
    const sy = typeof p.splitY === 'number' && p.splitY >= 22 && p.splitY <= 78 ? p.splitY : 48
    return { splitX: sx, splitY: sy, railCollapsed: Boolean(p.railCollapsed) }
  } catch {
    return { splitX: 48, splitY: 48, railCollapsed: false }
  }
}

function upsertSession(list: ChatSession[], session: ChatSession): ChatSession[] {
  const next = list.filter((item) => item.session_id !== session.session_id)
  next.unshift(session)
  return next
}

function isImportantEntry(entry: MemoryEntry): boolean {
  const val = entry.metadata?.important
  if (typeof val === 'boolean') return val
  if (val == null) return false
  return ['1', 'true', 'yes', 'y'].includes(String(val).trim().toLowerCase())
}

function rehydrateHistory(rawMessages: ChatMessage[]): {
  chatMessages: ChatMessage[]
  thinkingEntries: ThinkingEntry[]
  toolItems: ToolFeedItem[]
  chipsByMessageIndex: Record<number, InlineLinkChip[]>
} {
  const chatMessages: ChatMessage[] = []
  const thinkingEntries: ThinkingEntry[] = []
  const toolItems: ToolFeedItem[] = []
  const chipsByMessageIndex: Record<number, InlineLinkChip[]> = {}
  let pendingChips: InlineLinkChip[] = []

  for (let i = 0; i < rawMessages.length; i += 1) {
    const m = rawMessages[i]
    const meta = m.metadata || {}

    if (m.role === 'user') {
      pendingChips = []
      chatMessages.push(m)
      continue
    }

    if (m.role === 'assistant') {
      const reasoning = typeof meta.reasoning === 'string' ? meta.reasoning.trim() : ''
      const isIntermediate = Boolean(meta.intermediate)
      const narration =
        isIntermediate && m.content && m.content !== '(calling tools)' ? m.content.trim() : ''

      if (reasoning || narration) {
        const thinkId = m.message_id || `think-${i}`
        thinkingEntries.push({
          id: thinkId,
          reasoning,
          narration,
          model: typeof meta.model === 'string' ? meta.model : undefined,
          createdAt: m.created_at,
        })
        pendingChips.push({
          id: thinkId,
          target: 'thinking',
          label: `think`,
        })
      }

      if (!isIntermediate) {
        const idx = chatMessages.length
        chatMessages.push(m)
        if (pendingChips.length > 0) {
          chipsByMessageIndex[idx] = pendingChips
          pendingChips = []
        }
      }
      continue
    }

    if (m.role === 'tool') {
      const isCodemode = meta.kind === 'codemode' || meta.name === 'quickjs'
      const cellId = typeof meta.cell_id === 'string' ? meta.cell_id : undefined
      const itemId = cellId || m.message_id || `tool-${i}`
      const isErr = Boolean(meta.is_error || meta.status === 'error')
      let parsedResult: unknown = m.content
      if (isCodemode && typeof meta.output_preview === 'string') {
        try {
          parsedResult = JSON.parse(meta.output_preview)
        } catch {
          parsedResult = meta.output_preview
        }
      } else {
        try {
          parsedResult = JSON.parse(m.content)
        } catch {
          parsedResult = m.content
        }
      }

      toolItems.push({
        id: itemId,
        kind: isCodemode ? 'codemode' : 'tool',
        name: typeof meta.name === 'string' ? meta.name : isCodemode ? 'quickjs' : 'tool',
        status: isErr ? 'error' : 'ok',
        arguments: meta.arguments,
        result: parsedResult,
        wallMs: typeof meta.wall_ms === 'number' ? meta.wall_ms : null,
        toolCalls: typeof meta.tool_calls === 'number' ? meta.tool_calls : undefined,
        truncated: Boolean(meta.truncated),
        cellId,
        code: typeof meta.code === 'string' ? meta.code : undefined,
        scopeMode:
          meta.scope_mode === 'pure' ||
          meta.scope_mode === 'scratch-only' ||
          meta.scope_mode === 'target-touching'
            ? (meta.scope_mode as CodemodeScopeMode)
            : undefined,
        origin: 'model',
        untrusted: true,
      })

      pendingChips.push({
        id: itemId,
        target: 'tools',
        label: isCodemode
          ? `qjs:${(cellId || itemId).slice(-6)}${isErr ? '!' : ''}`
          : `${typeof meta.name === 'string' ? meta.name : 'tool'}${isErr ? '!' : ''}`,
        isError: isErr,
      })
    }
  }

  return { chatMessages, thinkingEntries, toolItems, chipsByMessageIndex }
}

export function App() {
  const initialEndpoints = loadSavedEndpoints()
  const initialLayout = loadSavedLayout()

  // Auth state
  const [authMode, setAuthMode] = useState<'tiered' | 'unified'>('tiered')
  const [authState, setAuthState] = useState<AuthGateState>('loading')
  const [authUser, setAuthUser] = useState<string | null>(null)
  const [loginUsername, setLoginUsername] = useState('operator')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loginBusy, setLoginBusy] = useState(false)

  // TUI layout state
  const [activeTab, setActiveTab] = useState<ViewTab>('workbench')
  const [activePane, setActivePane] = useState<PaneId>('chat')
  const [zoomedPane, setZoomedPane] = useState<PaneId | null>(null)
  const [railCollapsed, setRailCollapsed] = useState<boolean>(initialLayout.railCollapsed)
  const [splitX, setSplitX] = useState<number>(initialLayout.splitX)
  const [splitY, setSplitY] = useState<number>(initialLayout.splitY)
  const [highlightedThinkId, setHighlightedThinkId] = useState<string | null>(null)
  const [highlightedToolId, setHighlightedToolId] = useState<string | null>(null)
  const gridRef = useRef<HTMLDivElement>(null)

  // Model & chat state
  const [baseUrl, setBaseUrl] = useState(initialEndpoints.baseUrl)
  const [model, setModel] = useState(initialEndpoints.model)
  const [apiKey, setApiKey] = useState('')
  const [useTools, setUseTools] = useState(true)
  const [draft, setDraft] = useState('')
  const [threadState, setThreadState] = useState<{
    messages: ChatMessage[]
    chipsByMessageIndex: Record<number, InlineLinkChip[]>
  }>({ messages: [], chipsByMessageIndex: {} })
  const { messages, chipsByMessageIndex } = threadState
  const [thinkingEntries, setThinkingEntries] = useState<ThinkingEntry[]>([])
  const [toolItems, setToolItems] = useState<ToolFeedItem[]>([])
  const [liveReasoning, setLiveReasoning] = useState('')
  const [liveTurnKey, setLiveTurnKey] = useState<string | null>(null)
  const [liveContent, setLiveContent] = useState('')
  const pendingTurnChipsRef = useRef<InlineLinkChip[]>([])
  const activeAbortRef = useRef<AbortController | null>(null)
  const sessionLoadSeqRef = useRef(0)

  // Sessions & bridge status
  const [sessions, setSessions] = useState<ChatSession[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [bridgeStatus, setBridgeStatus] = useState<'loading' | 'online' | 'unauthorized' | 'offline'>('loading')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [savedNoticeId, setSavedNoticeId] = useState<string | null>(null)

  // Memories state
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
  const [editingMemoryId, setEditingMemoryId] = useState<string | null>(null)
  const [editingMemoryDraft, setEditingMemoryDraft] = useState('')

  // Operator, config, scope, engagement & codemode stats
  const [operatorStatus, setOperatorStatus] = useState<'unknown' | 'enabled' | 'disabled' | 'unauthorized'>('unknown')
  const [operatorError, setOperatorError] = useState('')
  const [operatorKeyInput, setOperatorKeyInput] = useState('')
  const [operatorBusy, setOperatorBusy] = useState(false)
  const [operatorMessage, setOperatorMessage] = useState('')

  const [runtimeConfig, setRuntimeConfig] = useState<RuntimeConfigView | null>(null)
  const [embedUrlInput, setEmbedUrlInput] = useState('')
  const [embedModelInput, setEmbedModelInput] = useState('')
  const [embedKeyInput, setEmbedKeyInput] = useState('')
  const [systemPromptInput, setSystemPromptInput] = useState('')
  const [configBusy, setConfigBusy] = useState(false)
  const [configNotice, setConfigNotice] = useState('')
  const [configError, setConfigError] = useState('')
  const [reindexRecommended, setReindexRecommended] = useState(false)

  const [scopeStatus, setScopeStatus] = useState<ScopeStatusView | null>(null)
  const [engagement, setEngagement] = useState<EngagementStatusView | null>(null)
  const [codemodeStats, setCodemodeStats] = useState<CodemodeStats | null>(null)
  const [findings, setFindings] = useState<FindingsResponse | null>(null)
  const [unknowns, setUnknowns] = useState<UnknownsResponse | null>(null)
  const [jobs, setJobs] = useState<JobsResponse | null>(null)
  const [statusError, setStatusError] = useState('')
  const [registryTools, setRegistryTools] = useState<RegistryToolItem[]>([])
  const [toolFilter, setToolFilter] = useState('')
  const [scopeHandleInput, setScopeHandleInput] = useState('')
  const [scopePlatformInput, setScopePlatformInput] = useState('lab')
  const [scopeIpInput, setScopeIpInput] = useState('')
  const [disablePrefixInput, setDisablePrefixInput] = useState('')
  const [scopeBusy, setScopeBusy] = useState(false)
  const [scopeError, setScopeError] = useState('')
  const [scopeNotice, setScopeNotice] = useState('')

  useEffect(() => {
    try {
      window.localStorage.setItem(ENDPOINT_STORAGE_KEY, JSON.stringify({ baseUrl, model }))
    } catch {
      // Ignore storage errors.
    }
  }, [baseUrl, model])

  useEffect(() => {
    try {
      window.localStorage.setItem(
        LAYOUT_STORAGE_KEY,
        JSON.stringify({ splitX, splitY, railCollapsed }),
      )
    } catch {
      // Ignore storage errors.
    }
  }, [splitX, splitY, railCollapsed])

  // Keyboard shortcuts: Alt+1..4 focus quadrant, Alt+Z zoom active, Alt+B toggle rail
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.altKey || e.ctrlKey || e.metaKey) return
      const key = e.key.toLowerCase()
      if (key === '1') {
        e.preventDefault()
        setActiveTab('workbench')
        setActivePane('thinking')
      } else if (key === '2') {
        e.preventDefault()
        setActiveTab('workbench')
        setActivePane('tools')
      } else if (key === '3') {
        e.preventDefault()
        setActiveTab('workbench')
        setActivePane('console')
      } else if (key === '4') {
        e.preventDefault()
        setActiveTab('workbench')
        setActivePane('chat')
      } else if (key === 'z') {
        e.preventDefault()
        setActiveTab('workbench')
        setZoomedPane((cur) => (cur ? null : activePane))
      } else if (key === 'b') {
        e.preventDefault()
        setRailCollapsed((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [activePane])

  const handleUnauthorized = useCallback((caught: unknown): boolean => {
    if (caught instanceof BridgeError && caught.status === 401) {
      setAuthState('locked')
      setAuthUser(null)
      setOperatorStatus('unauthorized')
      setBridgeStatus('unauthorized')
      return true
    }
    return false
  }, [])

  const refreshCodemodeStats = useCallback(async () => {
    try {
      const st = await bridge.codemodeStats()
      setCodemodeStats(st)
    } catch (caught) {
      handleUnauthorized(caught)
    }
  }, [handleUnauthorized])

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

  async function refreshOperatorControls() {
    setConfigError('')
    setScopeError('')
    setStatusError('')
    try {
      const [cfg, scope] = await Promise.all([
        bridge.getOperatorConfig(),
        bridge.getScopeStatus(),
      ])
      setRuntimeConfig(cfg)
      setEmbedUrlInput(cfg.embed_url)
      setEmbedModelInput(cfg.embed_model)
      setSystemPromptInput(cfg.system_prompt || '')
      if (!baseUrl.trim() && cfg.model_base_url) setBaseUrl(cfg.model_base_url)
      if (!model.trim() && cfg.model_name) setModel(cfg.model_name)
      setScopeStatus(scope)
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setConfigError(caught instanceof Error ? caught.message : 'Failed to load operator config.')
    }
    try {
      const eng = await bridge.getEngagement({ limit: 40 })
      setEngagement(eng)
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setStatusError(caught instanceof Error ? caught.message : 'Failed to load engagement status.')
    }
    try {
      const [fRes, uRes, jRes] = await Promise.all([
        bridge.getFindings({ includeClosed: true, limit: 100 }),
        bridge.getUnknowns({ includeClosed: true, limit: 100 }),
        bridge.getJobs({ limit: 50 }),
      ])
      setFindings(fRes)
      setUnknowns(uRes)
      setJobs(jRes)
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setStatusError((prev) =>
        prev || (caught instanceof Error ? caught.message : 'Failed to load hunt ledgers.'),
      )
    }
    try {
      const toolsResp = await bridge.listRegistryTools()
      setRegistryTools(toolsResp.tools)
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setRegistryTools([])
    }
    void refreshCodemodeStats()
  }

  async function checkAuthStatus() {
    setAuthState('loading')
    setLoginError('')
    try {
      const status = await bridge.authStatus()
      setAuthMode(status.auth_mode === 'unified' ? 'unified' : 'tiered')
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
      void refreshCodemodeStats()
      if (status.operator_unlocked) {
        void refreshOperatorControls()
      }
    } catch {
      setAuthState('offline')
      setBridgeStatus('offline')
    }
  }

  useEffect(() => {
    void checkAuthStatus()
  }, [])

  useEffect(() => {
    if (authState !== 'authenticated' || bridgeStatus !== 'online') return
    const timer = window.setInterval(() => {
      void refreshCodemodeStats()
    }, 15000)
    return () => window.clearInterval(timer)
  }, [authState, bridgeStatus, refreshCodemodeStats])

  useEffect(() => {
    if (authState === 'authenticated' && activeTab === 'memories' && bridgeStatus === 'online') {
      void refreshNamespaces()
      void refreshOperatorStatus()
      void refreshMemories(memoryNamespace, memoryQuery, memoryAgentFilter)
    }
    if (
      authState === 'authenticated' &&
      (activeTab === 'settings' || activeTab === 'status')
    ) {
      if (operatorStatus !== 'disabled') {
        void refreshOperatorStatus()
      }
      void refreshCodemodeStats()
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
    sessionLoadSeqRef.current += 1
    activeAbortRef.current?.abort()
    activeAbortRef.current = null
    try {
      await bridge.logout()
    } catch {
      // Clear local UI state even if network call fails.
    }
    setAuthState('locked')
    setAuthUser(null)
    setOperatorStatus('unauthorized')
    setOperatorKeyInput('')
    setOperatorMessage('')
    setRuntimeConfig(null)
    setScopeStatus(null)
    setEngagement(null)
    setCodemodeStats(null)
    setFindings(null)
    setUnknowns(null)
    setJobs(null)
    setRegistryTools([])
    setSessions([])
    setActiveSessionId(null)
    setThreadState({ messages: [], chipsByMessageIndex: {} })
    setThinkingEntries([])
    setToolItems([])
    pendingTurnChipsRef.current = []
    setLiveReasoning('')
    setLiveContent('')
    setLiveTurnKey(null)
    setMemories([])
    setApiKey('')
    setEmbedKeyInput('')
    setSystemPromptInput('')
    setActiveTab('workbench')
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
      await refreshOperatorControls()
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
      setRuntimeConfig(null)
      setScopeStatus(null)
      setEngagement(null)
      setFindings(null)
      setUnknowns(null)
      setJobs(null)
      setRegistryTools([])
      setOperatorMessage('Operator session locked.')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setOperatorError(caught instanceof Error ? caught.message : 'Failed to lock operator session.')
    } finally {
      setOperatorBusy(false)
    }
  }

  async function refreshOperatorStatus() {
    try {
      await bridge.operatorStatus()
      setOperatorStatus('enabled')
      setOperatorError('')
      await refreshOperatorControls()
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

  async function saveServerModelConfig() {
    setConfigBusy(true)
    setConfigError('')
    setConfigNotice('')
    try {
      const patch: Record<string, string | null> = {
        model_base_url: baseUrl.trim() || null,
        model_name: model.trim() || null,
      }
      if (apiKey.trim()) patch.model_api_key = apiKey.trim()
      const updated = await bridge.patchOperatorConfig(patch)
      setRuntimeConfig(updated)
      setApiKey('')
      setConfigNotice('Model connection saved server-side (0600).')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setConfigError(caught instanceof Error ? caught.message : 'Failed to save model config.')
    } finally {
      setConfigBusy(false)
    }
  }

  async function saveSystemPrompt(clear = false) {
    setConfigBusy(true)
    setConfigError('')
    setConfigNotice('')
    try {
      const value = clear ? null : systemPromptInput.trim() || null
      const updated = await bridge.patchOperatorConfig({ system_prompt: value })
      setRuntimeConfig(updated)
      setSystemPromptInput(updated.system_prompt || '')
      setConfigNotice(clear ? 'System prompt cleared.' : 'System prompt saved server-side.')
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setConfigError(caught instanceof Error ? caught.message : 'Failed to save system prompt.')
    } finally {
      setConfigBusy(false)
    }
  }

  async function saveEmbedConfig() {
    setConfigBusy(true)
    setConfigError('')
    setConfigNotice('')
    try {
      const patch: Record<string, string | null> = {
        embed_url: embedUrlInput.trim() || null,
        embed_model: embedModelInput.trim() || null,
      }
      if (embedKeyInput.trim()) patch.embed_api_key = embedKeyInput.trim()
      const updated = await bridge.patchOperatorConfig(patch)
      setRuntimeConfig(updated)
      setEmbedUrlInput(updated.embed_url)
      setEmbedModelInput(updated.embed_model)
      setEmbedKeyInput('')
      if (updated.reindex_recommended) setReindexRecommended(true)
      setConfigNotice(
        updated.reindex_recommended
          ? 'Embed settings updated. Re-index the tool registry.'
          : 'Embed settings saved server-side.',
      )
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setConfigError(caught instanceof Error ? caught.message : 'Failed to save embed config.')
    } finally {
      setConfigBusy(false)
    }
  }

  async function runReindex() {
    setConfigBusy(true)
    setConfigError('')
    setConfigNotice('')
    try {
      const res = await bridge.reindexRegistry(true)
      setReindexRecommended(false)
      setConfigNotice(
        `Re-indexed ${res.reindexed}/${res.discovered} tool(s)` +
          (res.skipped ? ` (${res.skipped} unchanged)` : '') +
          (res.embed_model ? ` with ${res.embed_model}.` : '.'),
      )
      const toolsResp = await bridge.listRegistryTools()
      setRegistryTools(toolsResp.tools)
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setConfigError(caught instanceof Error ? caught.message : 'Re-index failed.')
    } finally {
      setConfigBusy(false)
    }
  }

  async function handleArmScope() {
    if (!scopeHandleInput.trim()) return
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.armScope({
        handle: scopeHandleInput.trim(),
        platform: scopePlatformInput.trim() || 'lab',
      })
      setScopeHandleInput('')
      setScopeNotice('Scope armed.')
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to arm scope.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function handleDisarmScope() {
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.disarmScope()
      setScopeNotice('Scope disarmed (lab mode).')
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to disarm scope.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function handleAddScopeIp() {
    if (!scopeIpInput.trim()) return
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.addScopeIp(scopeIpInput.trim())
      setScopeIpInput('')
      setScopeNotice('Added IP/CIDR to armed scope.')
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to add IP.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function handleRemoveScopeIp(ip: string) {
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.removeScopeIp(ip)
      setScopeNotice(`Removed ${ip} from blessed allowlist.`)
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to remove IP.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function handleDisablePrefix(prefix: string) {
    const clean = prefix.trim()
    if (!clean) return
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.disableToolPrefixes([clean])
      setDisablePrefixInput('')
      setScopeNotice(`Disabled ${clean}`)
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to disable tool.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function handleEnablePrefix(prefix: string) {
    const clean = prefix.trim()
    if (!clean) return
    setScopeBusy(true)
    setScopeError('')
    setScopeNotice('')
    try {
      await bridge.enableToolPrefixes([clean])
      setScopeNotice(`Enabled ${clean}`)
      await refreshOperatorControls()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setScopeError(caught instanceof Error ? caught.message : 'Failed to enable tool.')
    } finally {
      setScopeBusy(false)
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
      if (bridgeStatus !== 'online') throw new Error('Bridge unavailable.')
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

  async function saveEditedMemory(entry: MemoryEntry) {
    const clean = editingMemoryDraft.trim()
    if (!clean) return
    let force = false
    if (isImportantEntry(entry)) {
      if (!window.confirm(`"${entry.id}" is marked important. Overwrite it as operator?`)) return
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
      setMemories((cur) => cur.map((item) => (item.id === entry.id ? { ...item, ...updated } : item)))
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
    setMemoryBusy(true)
    setError('')
    try {
      const updated = await bridge.operatorUpdateMemory(entry.id, {
        namespace: memoryNamespace.trim() || 'engagement',
        important: !isImportantEntry(entry),
      })
      setMemories((cur) => cur.map((item) => (item.id === entry.id ? { ...item, ...updated } : item)))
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
        let force = false
        if (isImportantEntry(entry)) {
          if (!window.confirm(`"${entry.id}" is marked important. Delete it as operator?`)) return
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
      setMemories((cur) => cur.filter((item) => item.id !== entry.id))
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to delete memory.')
    } finally {
      setMemoryBusy(false)
    }
  }

  const upsertToolItem = useCallback((next: ToolFeedItem) => {
    setToolItems((cur) => {
      const idx = cur.findIndex((i) => i.id === next.id || (next.cellId && i.cellId === next.cellId))
      if (idx >= 0) {
        return cur.map((item, i) =>
          i === idx
            ? { ...item, ...next, liveEvents: next.liveEvents ?? item.liveEvents }
            : item,
        )
      }
      return [...cur, next]
    })
  }, [])

  const appendCellEvent = useCallback((cellId: string, ev: CodemodeCellEvent, lastId: number) => {
    setToolItems((cur) =>
      cur.map((item) => {
        if (item.cellId !== cellId) return item
        const prev = item.liveEvents || []
        if (typeof ev.id === 'number' && prev.some((p) => p.id === ev.id)) return item
        return {
          ...item,
          liveEvents: [...prev, ev],
          lastEventId: Math.max(item.lastEventId ?? 0, lastId),
        }
      }),
    )
  }, [])

  async function ensureSession(): Promise<string | null> {
    if (activeSessionId) return activeSessionId
    if (bridgeStatus !== 'online') return null
    try {
      const created = await bridge.createSession({
        model: model.trim() || runtimeConfig?.model_name || undefined,
      })
      setSessions((cur) => upsertSession(cur, created))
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
    const loadSeq = ++sessionLoadSeqRef.current
    activeAbortRef.current?.abort()
    activeAbortRef.current = null
    pendingTurnChipsRef.current = []
    setBusy(false)
    setError('')
    setLiveReasoning('')
    setLiveContent('')
    setLiveTurnKey(null)
    setActiveSessionId(sessionId)
    setActiveTab('workbench')
    try {
      const data = await bridge.getChat(sessionId)
      if (sessionLoadSeqRef.current !== loadSeq) return
      const rehydrated = rehydrateHistory(data.messages)
      setThreadState({
        messages: rehydrated.chatMessages,
        chipsByMessageIndex: rehydrated.chipsByMessageIndex,
      })
      setThinkingEntries(rehydrated.thinkingEntries)
      setToolItems(rehydrated.toolItems)
      setSessions((cur) => upsertSession(cur, data.session))
      setBridgeStatus('online')
    } catch (caught) {
      if (sessionLoadSeqRef.current !== loadSeq) return
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to load conversation.')
    }
  }

  async function removeSession(sessionId: string) {
    setError('')
    try {
      await bridge.deleteSession(sessionId)
      setSessions((cur) => cur.filter((item) => item.session_id !== sessionId))
      if (activeSessionId === sessionId) startNewChat()
    } catch (caught) {
      if (handleUnauthorized(caught)) return
      setError(caught instanceof Error ? caught.message : 'Failed to delete conversation.')
    }
  }

  function startNewChat() {
    sessionLoadSeqRef.current += 1
    activeAbortRef.current?.abort()
    activeAbortRef.current = null
    setBusy(false)
    setActiveSessionId(null)
    setThreadState({ messages: [], chipsByMessageIndex: {} })
    setThinkingEntries([])
    setToolItems([])
    setLiveReasoning('')
    setLiveContent('')
    setLiveTurnKey(null)
    pendingTurnChipsRef.current = []
    setDraft('')
    setError('')
    setActiveTab('workbench')
  }

  function handleStreamEvent(event: StreamEvent) {
    if (event.type === 'session') {
      setSessions((cur) => upsertSession(cur, event.session))
      return
    }
    if (event.type === 'user_message') {
      pendingTurnChipsRef.current = []
      setThreadState((cur) => {
        const msgs = cur.messages
        if (msgs.length > 0 && !msgs[msgs.length - 1].message_id && msgs[msgs.length - 1].role === 'user') {
          return { ...cur, messages: [...msgs.slice(0, -1), event.message] }
        }
        return { ...cur, messages: [...msgs, event.message] }
      })
      return
    }
    if (event.type === 'thinking_delta') {
      if (event.turn_key) setLiveTurnKey(event.turn_key)
      setLiveReasoning((cur) => cur + event.text)
      return
    }
    if (event.type === 'content_delta') {
      setLiveContent((cur) => cur + event.text)
      return
    }
    if (event.type === 'thinking_message') {
      const thinkId = event.message_id || `live-think-${Date.now()}-${event.step ?? 0}`
      setThinkingEntries((cur) => [
        ...cur,
        {
          id: thinkId,
          turnKey: event.turn_key,
          step: event.step,
          reasoning: event.reasoning,
          narration: event.narration,
        },
      ])
      setLiveReasoning('')
      setLiveContent('')
      pendingTurnChipsRef.current = [
        ...pendingTurnChipsRef.current,
        { id: thinkId, target: 'thinking', label: 'think' },
      ]
      return
    }
    if (event.type === 'codemode_start') {
      const item: ToolFeedItem = {
        id: event.cell_id,
        kind: 'codemode',
        name: 'quickjs',
        status: 'running',
        cellId: event.cell_id,
        code: event.code,
        scopeMode: event.scope_mode,
        origin: 'model',
        liveEvents: [],
        lastEventId: 0,
        untrusted: true,
      }
      upsertToolItem(item)
      pendingTurnChipsRef.current = [
        ...pendingTurnChipsRef.current,
        { id: event.cell_id, target: 'tools', label: `qjs:${event.cell_id.slice(-6)}` },
      ]
      void refreshCodemodeStats()
      return
    }
    if (event.type === 'tool_call') {
      if (event.name === 'quickjs') return
      const item: ToolFeedItem = {
        id: `tc-${event.id}`,
        kind: 'tool',
        name: event.name,
        status: 'running',
        arguments: event.arguments,
        origin: 'model',
        untrusted: true,
      }
      upsertToolItem(item)
      pendingTurnChipsRef.current = [
        ...pendingTurnChipsRef.current,
        { id: item.id, target: 'tools', label: event.name },
      ]
      return
    }
    if (event.type === 'tool_result') {
      const meta = event.message?.metadata || {}
      const cellId = typeof meta.cell_id === 'string' ? meta.cell_id : undefined
      const isCodemode = event.name === 'quickjs' || meta.kind === 'codemode'
      const itemId = cellId || `tc-${event.id}`
      const resObj =
        event.result && typeof event.result === 'object'
          ? (event.result as Record<string, unknown>)
          : null
      upsertToolItem({
        id: itemId,
        kind: isCodemode ? 'codemode' : 'tool',
        name: event.name,
        status: event.is_error ? 'error' : 'ok',
        cellId,
        result: event.result,
        wallMs: resObj && typeof resObj.wall_ms === 'number' ? resObj.wall_ms : null,
        toolCalls: resObj && typeof resObj.tool_calls === 'number' ? resObj.tool_calls : undefined,
        truncated: Boolean(resObj && resObj.truncated),
        origin: 'model',
        untrusted: true,
      })
      void refreshCodemodeStats()
      return
    }
    if (event.type === 'assistant_message') {
      const replyMsg: ChatMessage = event.message || { role: 'assistant', content: event.content }
      const chips = pendingTurnChipsRef.current
      pendingTurnChipsRef.current = []
      setLiveContent('')
      setLiveReasoning('')
      setLiveTurnKey(null)
      setThreadState((cur) => {
        const nextIdx = cur.messages.length
        return {
          messages: [...cur.messages, replyMsg],
          chipsByMessageIndex:
            chips.length > 0
              ? { ...cur.chipsByMessageIndex, [nextIdx]: chips }
              : cur.chipsByMessageIndex,
        }
      })
      return
    }
    if (event.type === 'error') {
      setError(event.message)
      setLiveContent('')
      setLiveReasoning('')
    }
  }

  const hasModelConfigured = Boolean(
    (baseUrl.trim() || runtimeConfig?.model_base_url) &&
      (model.trim() || runtimeConfig?.model_name),
  )

  async function sendMessage(text = draft) {
    const content = text.trim()
    if (!content || !hasModelConfigured || busy) return
    setThreadState((cur) => ({
      ...cur,
      messages: [...cur.messages, { role: 'user', content }],
    }))
    setDraft('')
    setError('')
    setLiveReasoning('')
    setLiveContent('')
    setBusy(true)
    const ac = new AbortController()
    activeAbortRef.current = ac

    try {
      const sessionId = await ensureSession()
      if (ac.signal.aborted) return
      if (!sessionId) throw new Error('Could not open a chat session on the bridge.')
      await bridge.streamCompletion(
        sessionId,
        {
          text: content,
          baseUrl: baseUrl.trim() || undefined,
          model: model.trim() || undefined,
          apiKey: apiKey.trim() || undefined,
          useTools,
          signal: ac.signal,
        },
        (event) => {
          if (ac.signal.aborted) return
          handleStreamEvent(event)
        },
      )
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === 'AbortError') {
        if (activeAbortRef.current === ac) {
          setLiveContent('')
          setLiveReasoning('')
        }
        return
      }
      if (handleUnauthorized(caught)) return
      if (activeAbortRef.current === ac) {
        setError(caught instanceof Error ? caught.message : 'Chat request failed.')
      }
    } finally {
      if (activeAbortRef.current === ac) {
        activeAbortRef.current = null
        setBusy(false)
      }
    }
  }

  function startSplitDrag(axis: 'x' | 'y', event: MouseEvent) {
    event.preventDefault()
    const el = gridRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const onMove = (me: MouseEvent) => {
      if (axis === 'x') {
        const pct = ((me.clientX - rect.left) / rect.width) * 100
        setSplitX(Math.max(22, Math.min(78, pct)))
      } else {
        const pct = ((me.clientY - rect.top) / rect.height) * 100
        setSplitY(Math.max(22, Math.min(78, pct)))
      }
    }
    const onUp = () => {
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseup', onUp)
    }
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseup', onUp)
  }

  function handleJumpToChip(chip: InlineLinkChip) {
    setActiveTab('workbench')
    setZoomedPane(null)
    if (chip.target === 'thinking') {
      setActivePane('thinking')
      setHighlightedThinkId(chip.id)
      window.setTimeout(() => setHighlightedThinkId(null), 2200)
    } else {
      setActivePane('tools')
      setHighlightedToolId(chip.id)
      window.setTimeout(() => setHighlightedToolId(null), 2200)
    }
  }

  if (authState !== 'authenticated') {
    return (
      <AuthGate
        authState={authState}
        authMode={authMode}
        loginUsername={loginUsername}
        loginPassword={loginPassword}
        loginError={loginError}
        loginBusy={loginBusy}
        onUsernameChange={setLoginUsername}
        onPasswordChange={setLoginPassword}
        onDismissError={() => setLoginError('')}
        onSubmit={() => void submitLogin()}
        onRetry={() => void checkAuthStatus()}
      />
    )
  }

  const activeSession = sessions.find((s) => s.session_id === activeSessionId) || null
  const scopeLabel = scopeStatus?.armed ? 'ARM' : 'LAB'
  const engagementSlug =
    engagement?.current && typeof engagement.current.slug === 'string'
      ? engagement.current.slug
      : null
  const modelLabel = model.trim() || runtimeConfig?.model_name || 'no model'

  const paneTitle = (id: PaneId) => {
    switch (id) {
      case 'thinking':
        return 'THINKING'
      case 'tools':
        return 'TOOLS / QUICKJS'
      case 'console':
        return 'CONSOLE'
      case 'chat':
        return activeSession?.title ? `CHAT · ${activeSession.title}` : 'CHAT'
    }
  }

  const renderPaneHeader = (id: PaneId) => (
    <header class="tui-pane-head">
      <span class="tui-pane-title">
        <span class="tui-corner">┌─</span> {paneTitle(id)}
      </span>
      <div class="tui-pane-controls">
        <button
          type="button"
          class="tui-zoom-btn"
          onClick={(e) => {
            e.stopPropagation()
            setActivePane(id)
            setZoomedPane((cur) => (cur === id ? null : id))
          }}
          title={zoomedPane === id ? 'Restore 2×2 grid (Alt+Z)' : 'Zoom pane (Alt+Z)'}
        >
          {zoomedPane === id ? '◱' : '□'}
        </button>
      </div>
    </header>
  )

  return (
    <div class={`tui-shell ${railCollapsed ? 'rail-collapsed' : ''}`}>
      <SidebarRail
        collapsed={railCollapsed}
        activeTab={activeTab}
        sessions={sessions}
        activeSessionId={activeSessionId}
        activeMessageCount={messages.length}
        memoryNamespace={memoryNamespace}
        operatorStatus={operatorStatus}
        bridgeStatus={bridgeStatus}
        authUser={authUser}
        scopeLabel={scopeLabel}
        onToggleCollapse={() => setRailCollapsed((v) => !v)}
        onNewChat={startNewChat}
        onSelectTab={setActiveTab}
        onSelectSession={(id) => void selectSession(id)}
        onDeleteSession={(id) => void removeSession(id)}
        onSignOut={() => void signOut()}
      />

      <main class="tui-main">
        {activeTab === 'workbench' ? (
          <>
            <div
              class={`tui-grid ${zoomedPane ? `is-zoomed zoom-${zoomedPane}` : ''}`}
              ref={gridRef}
              style={
                zoomedPane
                  ? undefined
                  : {
                      gridTemplateColumns: `${splitX}% 6px minmax(0, 1fr)`,
                      gridTemplateRows: `${splitY}% 6px minmax(0, 1fr)`,
                    }
              }
            >
              {/* UL: Thinking */}
              <section
                class={`tui-pane pane-thinking ${activePane === 'thinking' ? 'is-focused' : ''}`}
                onMouseDown={() => setActivePane('thinking')}
              >
                {renderPaneHeader('thinking')}
                <ThinkingPane
                  entries={thinkingEntries}
                  liveReasoning={liveReasoning}
                  liveTurnKey={liveTurnKey}
                  highlightedId={highlightedThinkId}
                  memoryBusy={memoryBusy}
                  canSaveMemory={bridgeStatus === 'online'}
                  onSaveMemory={(text, key, modelTag) =>
                    void saveMemory(text, { noticeKey: key, source: 'assistant', modelTag })
                  }
                />
              </section>

              {!zoomedPane && (
                <div
                  class="tui-splitter split-v split-v-top"
                  role="separator"
                  aria-orientation="vertical"
                  onMouseDown={(e) => startSplitDrag('x', e)}
                />
              )}

              {/* UR: Tools / QuickJS */}
              <section
                class={`tui-pane pane-tools ${activePane === 'tools' ? 'is-focused' : ''}`}
                onMouseDown={() => setActivePane('tools')}
              >
                {renderPaneHeader('tools')}
                <ToolsQuickJSPane
                  items={toolItems}
                  highlightedId={highlightedToolId}
                  stats={codemodeStats}
                  activeSessionId={activeSessionId}
                  operatorUnlocked={operatorStatus === 'enabled'}
                  onOpenSettings={() => setActiveTab('settings')}
                  onUnauthorized={handleUnauthorized}
                  onUpsertItem={upsertToolItem}
                  onAppendCellEvent={appendCellEvent}
                  onStatsRefresh={() => void refreshCodemodeStats()}
                />
              </section>

              {!zoomedPane && (
                <>
                  <div
                    class="tui-splitter split-h split-h-left"
                    role="separator"
                    aria-orientation="horizontal"
                    onMouseDown={(e) => startSplitDrag('y', e)}
                  />
                  <div class="tui-splitter-cross" />
                  <div
                    class="tui-splitter split-h split-h-right"
                    role="separator"
                    aria-orientation="horizontal"
                    onMouseDown={(e) => startSplitDrag('y', e)}
                  />
                </>
              )}

              {/* BL: Console */}
              <section
                class={`tui-pane pane-console ${activePane === 'console' ? 'is-focused' : ''}`}
                onMouseDown={() => setActivePane('console')}
              >
                {renderPaneHeader('console')}
                {operatorStatus === 'enabled' ? (
                  <ConsoleLane
                    onUnauthorized={handleUnauthorized}
                    onScopeMaybeChanged={() => void refreshOperatorControls()}
                  />
                ) : (
                  <div class="pane-inner tui-locked-pane">
                    <p class="tui-muted">
                      Console locked. Unlock <code>OPERATOR_API_KEY</code> in{' '}
                      <button
                        type="button"
                        class="tui-chip"
                        onClick={() => setActiveTab('settings')}
                      >
                        Cfg
                      </button>{' '}
                      to enable REPL &amp; IPython kernel cells.
                    </p>
                  </div>
                )}
              </section>

              {!zoomedPane && (
                <div
                  class="tui-splitter split-v split-v-bot"
                  role="separator"
                  aria-orientation="vertical"
                  onMouseDown={(e) => startSplitDrag('x', e)}
                />
              )}

              {/* BR: Chat + Status bar */}
              <section
                class={`tui-pane pane-chat ${activePane === 'chat' ? 'is-focused' : ''}`}
                onMouseDown={() => setActivePane('chat')}
              >
                {renderPaneHeader('chat')}
                <ChatPane
                  messages={messages}
                  liveContent={liveContent}
                  chipsByMessageIndex={chipsByMessageIndex}
                  suggestions={SUGGESTIONS}
                  draft={draft}
                  useTools={useTools}
                  busy={busy}
                  hasModelConfigured={hasModelConfigured}
                  bridgeOnline={bridgeStatus === 'online'}
                  error={error}
                  savedNoticeId={savedNoticeId}
                  memoryBusy={memoryBusy}
                  scopeStatus={scopeStatus}
                  engagementSlug={engagementSlug}
                  codemodeStats={codemodeStats}
                  modelLabel={modelLabel}
                  onDraftChange={setDraft}
                  onToggleTools={() => setUseTools((v) => !v)}
                  onSend={(t) => void sendMessage(t)}
                  onStop={() => activeAbortRef.current?.abort()}
                  onDismissError={() => setError('')}
                  onSaveMemory={(text, key, modelTag) =>
                    void saveMemory(text, { noticeKey: key, source: 'assistant', modelTag })
                  }
                  onJumpToChip={handleJumpToChip}
                  onOpenStatus={() => setActiveTab('status')}
                />
              </section>
            </div>

            {/* Mobile single-pane switcher */}
            <nav class="mobile-pane-bar" aria-label="Mobile pane switcher">
              {(['thinking', 'tools', 'console', 'chat'] as PaneId[]).map((pid) => (
                <button
                  key={pid}
                  type="button"
                  class={activePane === pid ? 'active' : ''}
                  onClick={() => {
                    setActivePane(pid)
                    setZoomedPane(pid)
                  }}
                >
                  {pid === 'thinking' ? 'THK' : pid === 'tools' ? 'QJS' : pid === 'console' ? 'CON' : 'CHT'}
                </button>
              ))}
            </nav>
          </>
        ) : activeTab === 'status' ? (
          <div class="subview-scroll">
            <header class="topbar">
              <div class="breadcrumb">
                <span>daHARNESS</span>
                <span class="breadcrumb-slash">/</span>
                <strong>Status &amp; Engagement</strong>
              </div>
              <button type="button" class="tui-chip" onClick={() => setActiveTab('workbench')}>
                ← Hunt TUI
              </button>
            </header>
            <StatusView
              operatorUnlocked={operatorStatus === 'enabled'}
              scopeStatus={scopeStatus}
              engagement={engagement}
              codemodeStats={codemodeStats}
              findings={findings}
              unknowns={unknowns}
              jobs={jobs}
              error={statusError}
              onRefresh={() => {
                if (operatorStatus === 'enabled') void refreshOperatorControls()
                else void refreshCodemodeStats()
              }}
              onOpenSettings={() => setActiveTab('settings')}
            />
          </div>
        ) : activeTab === 'memories' ? (
          <div class="subview-scroll">
            <header class="topbar">
              <div class="breadcrumb">
                <span>daHARNESS</span>
                <span class="breadcrumb-slash">/</span>
                <strong>Memories</strong>
              </div>
              <button type="button" class="tui-chip" onClick={() => setActiveTab('workbench')}>
                ← Hunt TUI
              </button>
            </header>
            <MemoriesView
              error={error}
              bridgeStatus={bridgeStatus}
              operatorStatus={operatorStatus}
              memories={memories}
              memoryNamespace={memoryNamespace}
              availableNamespaces={availableNamespaces}
              customNamespaceMode={customNamespaceMode}
              memoryQuery={memoryQuery}
              memoryDraft={memoryDraft}
              memoryAgentFilter={memoryAgentFilter}
              memorySearchMode={memorySearchMode}
              memoryWarning={memoryWarning}
              memoryBusy={memoryBusy}
              editingMemoryId={editingMemoryId}
              editingMemoryDraft={editingMemoryDraft}
              onDismissError={() => setError('')}
              onQueryChange={setMemoryQuery}
              onNamespaceChange={setMemoryNamespace}
              onCustomNamespaceModeChange={setCustomNamespaceMode}
              onAgentFilterChange={setMemoryAgentFilter}
              onDraftChange={setMemoryDraft}
              onEditDraftChange={setEditingMemoryDraft}
              onSearch={(ns) =>
                void refreshMemories(ns ?? memoryNamespace, memoryQuery, memoryAgentFilter)
              }
              onSaveDraft={() => void saveMemory(memoryDraft, { source: 'user' })}
              onToggleImportant={(e) => void toggleImportant(e)}
              onStartEdit={(e) => {
                setEditingMemoryId(e.id)
                setEditingMemoryDraft(e.document)
              }}
              onCancelEdit={() => {
                setEditingMemoryId(null)
                setEditingMemoryDraft('')
              }}
              onSaveEdit={(e) => void saveEditedMemory(e)}
              onForget={(e) => void forgetMemory(e)}
            />
          </div>
        ) : (
          <div class="subview-scroll">
            <header class="topbar">
              <div class="breadcrumb">
                <span>daHARNESS</span>
                <span class="breadcrumb-slash">/</span>
                <strong>Settings</strong>
              </div>
              <button type="button" class="tui-chip" onClick={() => setActiveTab('workbench')}>
                ← Hunt TUI
              </button>
            </header>
            <SettingsView
              authMode={authMode}
              operatorStatus={operatorStatus}
              operatorError={operatorError}
              operatorKeyInput={operatorKeyInput}
              operatorBusy={operatorBusy}
              operatorMessage={operatorMessage}
              hasModelConfigured={hasModelConfigured}
              baseUrl={baseUrl}
              model={model}
              apiKey={apiKey}
              runtimeConfig={runtimeConfig}
              embedUrlInput={embedUrlInput}
              embedModelInput={embedModelInput}
              embedKeyInput={embedKeyInput}
              systemPromptInput={systemPromptInput}
              configBusy={configBusy}
              configNotice={configNotice}
              configError={configError}
              reindexRecommended={reindexRecommended}
              scopeStatus={scopeStatus}
              registryTools={registryTools}
              toolFilter={toolFilter}
              scopeHandleInput={scopeHandleInput}
              scopePlatformInput={scopePlatformInput}
              scopeIpInput={scopeIpInput}
              disablePrefixInput={disablePrefixInput}
              scopeBusy={scopeBusy}
              scopeError={scopeError}
              scopeNotice={scopeNotice}
              onOperatorKeyChange={setOperatorKeyInput}
              onDismissOperatorError={() => setOperatorError('')}
              onUnlockOperator={() => void unlockOperator()}
              onLockOperator={() => void lockOperator()}
              onBaseUrlChange={setBaseUrl}
              onModelChange={setModel}
              onApiKeyChange={setApiKey}
              onSaveServerModelConfig={() => void saveServerModelConfig()}
              onSystemPromptChange={setSystemPromptInput}
              onSaveSystemPrompt={(clear) => void saveSystemPrompt(clear)}
              onDismissConfigError={() => setConfigError('')}
              onEmbedUrlChange={setEmbedUrlInput}
              onEmbedModelChange={setEmbedModelInput}
              onEmbedKeyChange={setEmbedKeyInput}
              onSaveEmbedConfig={() => void saveEmbedConfig()}
              onRunReindex={() => void runReindex()}
              onDismissScopeError={() => setScopeError('')}
              onScopeHandleChange={setScopeHandleInput}
              onScopePlatformChange={setScopePlatformInput}
              onScopeIpChange={setScopeIpInput}
              onDisablePrefixChange={setDisablePrefixInput}
              onToolFilterChange={setToolFilter}
              onArmScope={() => void handleArmScope()}
              onDisarmScope={() => void handleDisarmScope()}
              onAddScopeIp={() => void handleAddScopeIp()}
              onRemoveScopeIp={(ip) => void handleRemoveScopeIp(ip)}
              onDisablePrefix={(p) => void handleDisablePrefix(p)}
              onEnablePrefix={(p) => void handleEnablePrefix(p)}
            />
          </div>
        )}
      </main>
    </div>
  )
}
