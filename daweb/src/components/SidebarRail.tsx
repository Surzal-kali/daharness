import type { ChatSession } from '../bridge.ts'

export type ViewTab = 'workbench' | 'status' | 'memories' | 'settings'

type Props = {
  collapsed: boolean
  activeTab: ViewTab
  sessions: ChatSession[]
  activeSessionId: string | null
  activeMessageCount: number
  memoryNamespace: string
  operatorStatus: 'unknown' | 'enabled' | 'disabled' | 'unauthorized'
  bridgeStatus: 'loading' | 'online' | 'unauthorized' | 'offline'
  authUser: string | null
  scopeLabel: string
  onToggleCollapse: () => void
  onNewChat: () => void
  onSelectTab: (tab: ViewTab) => void
  onSelectSession: (id: string) => void
  onDeleteSession: (id: string) => void
  onSignOut: () => void
}

export function SidebarRail({
  collapsed,
  activeTab,
  sessions,
  activeSessionId,
  activeMessageCount,
  memoryNamespace,
  operatorStatus,
  bridgeStatus,
  authUser,
  scopeLabel,
  onToggleCollapse,
  onNewChat,
  onSelectTab,
  onSelectSession,
  onDeleteSession,
  onSignOut,
}: Props) {
  return (
    <aside class={`tui-rail ${collapsed ? 'is-collapsed' : ''}`} aria-label="Navigation rail">
      <div class="rail-head">
        {!collapsed && (
          <div class="brand rail-brand">
            <span class="brand-mark">DA</span>
            <span>
              <strong>daHARNESS</strong>
              <small>BROWSER TUI</small>
            </span>
          </div>
        )}
        <button
          type="button"
          class="rail-toggle"
          onClick={onToggleCollapse}
          title={collapsed ? 'Expand rail (Alt+B)' : 'Collapse rail (Alt+B)'}
          aria-label={collapsed ? 'Expand navigation rail' : 'Collapse navigation rail'}
        >
          {collapsed ? '»' : '«'}
        </button>
      </div>

      <button class="new-chat-button rail-new" onClick={onNewChat} title="New session">
        <span aria-hidden="true">+</span>
        {!collapsed && <span>New</span>}
      </button>

      <nav class="rail-nav" aria-label="Workspace views">
        <button
          type="button"
          class={`nav-item nav-button ${activeTab === 'workbench' ? 'active' : ''}`}
          onClick={() => onSelectTab('workbench')}
          title="Workbench (2×2 TUI)"
        >
          <span class="nav-glyph" aria-hidden="true">⊞</span>
          {!collapsed && (
            <>
              <span>Hunt</span>
              <span class="nav-tag">{activeSessionId ? activeMessageCount : 'NEW'}</span>
            </>
          )}
        </button>
        <button
          type="button"
          class={`nav-item nav-button ${activeTab === 'status' ? 'active' : ''}`}
          onClick={() => onSelectTab('status')}
          title="Scope, engagement & stats"
        >
          <span class="nav-glyph" aria-hidden="true">◎</span>
          {!collapsed && (
            <>
              <span>Status</span>
              <span class="nav-tag">{scopeLabel}</span>
            </>
          )}
        </button>
        <button
          type="button"
          class={`nav-item nav-button ${activeTab === 'memories' ? 'active' : ''}`}
          onClick={() => onSelectTab('memories')}
          title="Shared vector memory"
        >
          <span class="nav-glyph" aria-hidden="true">◇</span>
          {!collapsed && (
            <>
              <span>Mem</span>
              <span class="nav-tag">{memoryNamespace}</span>
            </>
          )}
        </button>
        <button
          type="button"
          class={`nav-item nav-button ${activeTab === 'settings' ? 'active' : ''}`}
          onClick={() => onSelectTab('settings')}
          title="Operator & model settings"
        >
          <span class="nav-glyph" aria-hidden="true">⚙</span>
          {!collapsed && (
            <>
              <span>Cfg</span>
              <span class="nav-tag">{operatorStatus === 'enabled' ? 'OP' : 'LK'}</span>
            </>
          )}
        </button>
      </nav>

      {!collapsed && sessions.length > 0 && (
        <div class="rail-sessions">
          <p class="section-label">SESSIONS</p>
          <ul class="session-list">
            {sessions.map((session) => (
              <li
                key={session.session_id}
                class={`session-item ${session.session_id === activeSessionId ? 'active' : ''}`}
              >
                <button
                  class="session-select"
                  onClick={() => onSelectSession(session.session_id)}
                  title={session.title}
                >
                  <span class="session-title">{session.title}</span>
                  <span class="session-count">{session.message_count ?? 0}</span>
                </button>
                <button
                  class="session-delete"
                  onClick={() => onDeleteSession(session.session_id)}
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

      <div class="rail-footer">
        <span class={`footer-pulse ${bridgeStatus === 'online' ? 'online' : ''}`} />
        {!collapsed && (
          <>
            <span class="footer-label">
              {bridgeStatus === 'online'
                ? authUser || 'operator'
                : bridgeStatus === 'unauthorized'
                  ? 'expired'
                  : 'offline'}
            </span>
            <button class="signout-button" type="button" onClick={onSignOut}>
              Exit
            </button>
          </>
        )}
      </div>
    </aside>
  )
}
