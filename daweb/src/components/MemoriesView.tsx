import type { MemoryEntry } from '../bridge.ts'

type Props = {
  error: string
  bridgeStatus: 'loading' | 'online' | 'unauthorized' | 'offline'
  operatorStatus: 'unknown' | 'enabled' | 'disabled' | 'unauthorized'
  memories: MemoryEntry[]
  memoryNamespace: string
  availableNamespaces: string[]
  customNamespaceMode: boolean
  memoryQuery: string
  memoryDraft: string
  memoryAgentFilter: string
  memorySearchMode: string
  memoryWarning: string
  memoryBusy: boolean
  editingMemoryId: string | null
  editingMemoryDraft: string
  onDismissError: () => void
  onQueryChange: (val: string) => void
  onNamespaceChange: (val: string) => void
  onCustomNamespaceModeChange: (val: boolean) => void
  onAgentFilterChange: (val: string) => void
  onDraftChange: (val: string) => void
  onEditDraftChange: (val: string) => void
  onSearch: (ns?: string) => void
  onSaveDraft: () => void
  onToggleImportant: (entry: MemoryEntry) => void
  onStartEdit: (entry: MemoryEntry) => void
  onCancelEdit: () => void
  onSaveEdit: (entry: MemoryEntry) => void
  onForget: (entry: MemoryEntry) => void
}

function isImportantEntry(entry: MemoryEntry): boolean {
  const val = entry.metadata?.important
  if (typeof val === 'boolean') return val
  if (val == null) return false
  return ['1', 'true', 'yes', 'y'].includes(String(val).trim().toLowerCase())
}

export function MemoriesView({
  error,
  bridgeStatus,
  operatorStatus,
  memories,
  memoryNamespace,
  availableNamespaces,
  customNamespaceMode,
  memoryQuery,
  memoryDraft,
  memoryAgentFilter,
  memorySearchMode,
  memoryWarning,
  memoryBusy,
  editingMemoryId,
  editingMemoryDraft,
  onDismissError,
  onQueryChange,
  onNamespaceChange,
  onCustomNamespaceModeChange,
  onAgentFilterChange,
  onDraftChange,
  onEditDraftChange,
  onSearch,
  onSaveDraft,
  onToggleImportant,
  onStartEdit,
  onCancelEdit,
  onSaveEdit,
  onForget,
}: Props) {
  return (
    <section class="memory-panel">
      {error && (
        <div class="error-banner" role="alert">
          <span>{error}</span>
          <button onClick={onDismissError} aria-label="Dismiss error">
            ×
          </button>
        </div>
      )}

      <div class="memory-toolbar">
        <form
          class="memory-search-form"
          onSubmit={(event) => {
            event.preventDefault()
            onSearch()
          }}
        >
          <input
            class="field-input memory-query-input"
            type="text"
            placeholder="Search pool memories (semantic with keyword fallback)…"
            value={memoryQuery}
            onInput={(event) => onQueryChange(event.currentTarget.value)}
          />
          {customNamespaceMode ? (
            <>
              <input
                class="field-input memory-ns-input"
                type="text"
                placeholder="new_namespace"
                value={memoryNamespace}
                onInput={(event) => onNamespaceChange(event.currentTarget.value)}
                aria-label="New memory namespace"
              />
              <button
                class="memory-action-button"
                type="button"
                onClick={() => {
                  onCustomNamespaceModeChange(false)
                  const fallback = availableNamespaces[0] || 'engagement'
                  onNamespaceChange(fallback)
                  onSearch(fallback)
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
                  onCustomNamespaceModeChange(true)
                  onNamespaceChange('')
                  return
                }
                onNamespaceChange(val)
                onSearch(val)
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
            onInput={(event) => onAgentFilterChange(event.currentTarget.value)}
            aria-label="Filter by agent id"
          />
          <button
            class="memory-action-button"
            type="submit"
            disabled={memoryBusy || bridgeStatus !== 'online'}
          >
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
                  ? 'locked (unlock in Cfg)'
                  : 'checking'}
          </code>
        </p>
      </div>

      <form
        class="memory-add-form"
        onSubmit={(event) => {
          event.preventDefault()
          onSaveDraft()
        }}
      >
        <textarea
          class="field-input"
          rows={2}
          placeholder="Add to the shared pool (user notes omit agent_id)…"
          value={memoryDraft}
          onInput={(event) => onDraftChange(event.currentTarget.value)}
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
        <p class="memory-empty">Bridge is offline. Start api_gateway.py to browse or store memories.</p>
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
                          onClick={() => onToggleImportant(entry)}
                          disabled={memoryBusy}
                        >
                          {isProtected ? 'Unprotect' : 'Protect'}
                        </button>
                        <button
                          class="remember-button"
                          onClick={() => (isEditing ? onCancelEdit() : onStartEdit(entry))}
                          disabled={memoryBusy}
                        >
                          {isEditing ? 'Cancel' : 'Edit'}
                        </button>
                      </>
                    )}
                    <button
                      class="session-delete"
                      onClick={() => onForget(entry)}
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
                      onInput={(event) => onEditDraftChange(event.currentTarget.value)}
                    />
                    <button
                      class="memory-action-button primary"
                      onClick={() => onSaveEdit(entry)}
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
  )
}
