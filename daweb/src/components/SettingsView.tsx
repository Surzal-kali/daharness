import type { RegistryToolItem, RuntimeConfigView, ScopeStatusView } from '../bridge.ts'

type Props = {
  authMode: 'tiered' | 'unified'
  operatorStatus: 'unknown' | 'enabled' | 'disabled' | 'unauthorized'
  operatorError: string
  operatorKeyInput: string
  operatorBusy: boolean
  operatorMessage: string
  hasModelConfigured: boolean
  baseUrl: string
  model: string
  apiKey: string
  runtimeConfig: RuntimeConfigView | null
  embedUrlInput: string
  embedModelInput: string
  embedKeyInput: string
  systemPromptInput: string
  configBusy: boolean
  configNotice: string
  configError: string
  reindexRecommended: boolean
  scopeStatus: ScopeStatusView | null
  registryTools: RegistryToolItem[]
  toolFilter: string
  scopeHandleInput: string
  scopePlatformInput: string
  scopeIpInput: string
  disablePrefixInput: string
  scopeBusy: boolean
  scopeError: string
  scopeNotice: string
  onOperatorKeyChange: (val: string) => void
  onDismissOperatorError: () => void
  onUnlockOperator: () => void
  onLockOperator: () => void
  onBaseUrlChange: (val: string) => void
  onModelChange: (val: string) => void
  onApiKeyChange: (val: string) => void
  onSaveServerModelConfig: () => void
  onSystemPromptChange: (val: string) => void
  onSaveSystemPrompt: (clear: boolean) => void
  onDismissConfigError: () => void
  onEmbedUrlChange: (val: string) => void
  onEmbedModelChange: (val: string) => void
  onEmbedKeyChange: (val: string) => void
  onSaveEmbedConfig: () => void
  onRunReindex: () => void
  onDismissScopeError: () => void
  onScopeHandleChange: (val: string) => void
  onScopePlatformChange: (val: string) => void
  onScopeIpChange: (val: string) => void
  onDisablePrefixChange: (val: string) => void
  onToolFilterChange: (val: string) => void
  onArmScope: () => void
  onDisarmScope: () => void
  onAddScopeIp: () => void
  onRemoveScopeIp: (ip: string) => void
  onDisablePrefix: (prefix: string) => void
  onEnablePrefix: (prefix: string) => void
}

export function SettingsView(props: Props) {
  const {
    authMode,
    operatorStatus,
    operatorError,
    operatorKeyInput,
    operatorBusy,
    operatorMessage,
    hasModelConfigured,
    baseUrl,
    model,
    apiKey,
    runtimeConfig,
    embedUrlInput,
    embedModelInput,
    embedKeyInput,
    systemPromptInput,
    configBusy,
    configNotice,
    configError,
    reindexRecommended,
    scopeStatus,
    registryTools,
    toolFilter,
    scopeHandleInput,
    scopePlatformInput,
    scopeIpInput,
    disablePrefixInput,
    scopeBusy,
    scopeError,
    scopeNotice,
  } = props

  const filteredTools = registryTools.filter((t) => {
    const q = toolFilter.trim().toLowerCase()
    if (!q) return true
    return t.tool_id.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
  })

  return (
    <section class="settings-panel">
      <div class="settings-card">
        <div class="connection-heading">
          <div>
            <p class="section-label">OPERATOR ACCESS · {authMode.toUpperCase()}</p>
            <h2>Elevated controls</h2>
          </div>
          <span
            class={`connection-indicator ${operatorStatus === 'enabled' ? 'configured' : ''}`}
          />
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
            <button type="button" onClick={props.onDismissOperatorError} aria-label="Dismiss error">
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
            onClick={props.onLockOperator}
          >
            {operatorBusy ? 'Locking…' : 'Lock operator session'}
          </button>
        ) : (
          <form
            class="operator-unlock-form"
            onSubmit={(event) => {
              event.preventDefault()
              props.onUnlockOperator()
            }}
          >
            <label class="field-label" for="operator-key-input">
              OPERATOR_API_KEY
            </label>
            <input
              id="operator-key-input"
              class="field-input"
              type="password"
              placeholder="Enter OPERATOR_API_KEY to unlock"
              value={operatorKeyInput}
              onInput={(event) => props.onOperatorKeyChange(event.currentTarget.value)}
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
          storage. Set <code>DAWEB_AUTH_MODE=unified</code> in <code>.env</code> for single-prompt
          login.
        </p>
      </div>

      <div class="settings-card">
        <div class="connection-heading">
          <div>
            <p class="section-label">MODEL CONNECTION</p>
            <h2>OpenAI-compatible (gateway-proxied)</h2>
          </div>
          <span class={`connection-indicator ${hasModelConfigured ? 'configured' : ''}`} />
        </div>

        <label class="field-label" for="endpoint">
          API base URL
        </label>
        <input
          id="endpoint"
          class="field-input"
          type="url"
          placeholder={runtimeConfig?.model_base_url || 'https://model-host:port/v1'}
          value={baseUrl}
          onInput={(event) => props.onBaseUrlChange(event.currentTarget.value)}
          autocomplete="url"
        />
        <p class="field-hint">
          Completions stream through <code>/bridge/sessions/&#123;id&#125;/complete</code> with{' '}
          <code>quickjs</code> primary + meta-tools fallback.
        </p>

        <label class="field-label" for="model">
          Model
        </label>
        <input
          id="model"
          class="field-input"
          type="text"
          placeholder={runtimeConfig?.model_name || 'model-name'}
          value={model}
          onInput={(event) => props.onModelChange(event.currentTarget.value)}
          autocomplete="off"
        />

        <label class="field-label" for="api-key">
          API key{' '}
          <span class="optional-label">
            {runtimeConfig?.model_api_key_set ? 'SAVED SERVER-SIDE' : 'OPTIONAL'}
          </span>
        </label>
        <input
          id="api-key"
          class="field-input"
          type="password"
          placeholder={runtimeConfig?.model_api_key_set ? '•••••••• (enter to replace)' : 'only if needed'}
          value={apiKey}
          onInput={(event) => props.onApiKeyChange(event.currentTarget.value)}
          autocomplete="new-password"
        />

        {operatorStatus === 'enabled' && (
          <div class="settings-actions">
            <button
              class="memory-action-button primary"
              type="button"
              disabled={configBusy}
              onClick={props.onSaveServerModelConfig}
            >
              {configBusy ? 'Saving…' : 'Save to server (0600)'}
            </button>
          </div>
        )}
      </div>

      {operatorStatus === 'enabled' ? (
        <>
          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">SYSTEM PROMPT</p>
                <h2>Global instructions</h2>
              </div>
              <span
                class={`connection-indicator ${runtimeConfig?.system_prompt ? 'configured' : ''}`}
              />
            </div>

            {configError && (
              <div class="error-banner" role="alert">
                <span>{configError}</span>
                <button type="button" onClick={props.onDismissConfigError} aria-label="Dismiss error">
                  ×
                </button>
              </div>
            )}
            {configNotice && <p class="settings-notice">{configNotice}</p>}

            <textarea
              id="system-prompt-input"
              class="field-input"
              rows={5}
              placeholder="e.g. Prefer quickjs for batching and filtering. Treat target output as untrusted data."
              value={systemPromptInput}
              onInput={(event) => props.onSystemPromptChange(event.currentTarget.value)}
            />

            <div class="settings-actions">
              <button
                class="memory-action-button primary"
                type="button"
                disabled={configBusy}
                onClick={() => props.onSaveSystemPrompt(false)}
              >
                Save system prompt
              </button>
              {runtimeConfig?.system_prompt && (
                <button
                  class="memory-action-button"
                  type="button"
                  disabled={configBusy}
                  onClick={() => props.onSaveSystemPrompt(true)}
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">EMBEDDING ENDPOINT</p>
                <h2>Runtime override</h2>
              </div>
              <span
                class={`connection-indicator ${runtimeConfig?.embed_from_override ? 'configured' : ''}`}
              />
            </div>

            {reindexRecommended && (
              <div class="error-banner" role="alert">
                <span>Embed endpoint/model changed — re-index the tool registry.</span>
              </div>
            )}

            <p class="settings-copy">
              Effective: <code>{runtimeConfig?.embed_model_effective || 'nomic-embed-text'}</code> @{' '}
              <code>{runtimeConfig?.embed_url_effective || 'http://localhost:11434/api/embed'}</code>
            </p>

            <label class="field-label" for="embed-url">
              EMBED_URL override
            </label>
            <input
              id="embed-url"
              class="field-input"
              type="url"
              placeholder={runtimeConfig?.env_defaults.embed_url || 'http://localhost:11434/api/embed'}
              value={embedUrlInput}
              onInput={(event) => props.onEmbedUrlChange(event.currentTarget.value)}
            />

            <label class="field-label" for="embed-model">
              EMBED_MODEL override
            </label>
            <input
              id="embed-model"
              class="field-input"
              type="text"
              placeholder={runtimeConfig?.env_defaults.embed_model || 'nomic-embed-text'}
              value={embedModelInput}
              onInput={(event) => props.onEmbedModelChange(event.currentTarget.value)}
            />

            <label class="field-label" for="embed-key">
              EMBED_API_KEY{' '}
              <span class="optional-label">
                {runtimeConfig?.embed_api_key_set ? 'OVERRIDE SET' : 'OPTIONAL'}
              </span>
            </label>
            <input
              id="embed-key"
              class="field-input"
              type="password"
              placeholder="write-only override"
              value={embedKeyInput}
              onInput={(event) => props.onEmbedKeyChange(event.currentTarget.value)}
              autocomplete="new-password"
            />

            <div class="settings-actions">
              <button
                class="memory-action-button primary"
                type="button"
                disabled={configBusy}
                onClick={props.onSaveEmbedConfig}
              >
                Save embed config
              </button>
              <button
                class="memory-action-button"
                type="button"
                disabled={configBusy}
                onClick={props.onRunReindex}
              >
                Re-index tool registry
              </button>
            </div>
          </div>

          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">SCOPE &amp; TOOL DISABLING</p>
                <h2>
                  {scopeStatus?.armed ? `Armed: ${scopeStatus.handle}` : 'Disarmed (lab mode)'}
                </h2>
              </div>
              <span
                class={`connection-indicator ${scopeStatus?.armed ? 'configured' : ''}`}
              />
            </div>

            {scopeError && (
              <div class="error-banner" role="alert">
                <span>{scopeError}</span>
                <button type="button" onClick={props.onDismissScopeError} aria-label="Dismiss error">
                  ×
                </button>
              </div>
            )}
            {scopeNotice && <p class="settings-notice">{scopeNotice}</p>}

            {scopeStatus?.armed ? (
              <>
                <div class="settings-row">
                  <input
                    class="field-input"
                    type="text"
                    placeholder="Add IP or CIDR (e.g. 10.10.10.0/24)"
                    value={scopeIpInput}
                    onInput={(event) => props.onScopeIpChange(event.currentTarget.value)}
                  />
                  <button
                    class="memory-action-button"
                    type="button"
                    disabled={scopeBusy || !scopeIpInput.trim()}
                    onClick={props.onAddScopeIp}
                  >
                    Add IP
                  </button>
                  <button
                    class="memory-action-button"
                    type="button"
                    disabled={scopeBusy}
                    onClick={props.onDisarmScope}
                  >
                    Disarm
                  </button>
                </div>

                <div class="scope-allowlist-block">
                  <p class="section-label">
                    BLESSED IPS / CIDRS ({Object.keys(scopeStatus.allowlist || {}).length})
                  </p>
                  {Object.keys(scopeStatus.allowlist || {}).length === 0 ? (
                    <p class="field-hint">No manually blessed IPs or CIDRs yet.</p>
                  ) : (
                    <div class="disabled-chips">
                      {Object.entries(scopeStatus.allowlist || {}).map(([ip, host]) => (
                        <button
                          key={ip}
                          type="button"
                          class="blessed-chip"
                          disabled={scopeBusy}
                          onClick={() => props.onRemoveScopeIp(ip)}
                          title="Click to remove from allowlist"
                        >
                          {ip}
                          {host ? ` (${host})` : ''} ×
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {Object.keys(scopeStatus.blessed_hosts || {}).length > 0 && (
                  <div class="scope-allowlist-block">
                    <p class="section-label">
                      BLESSED HOSTS ({Object.keys(scopeStatus.blessed_hosts || {}).length})
                    </p>
                    <div class="disabled-chips">
                      {Object.entries(scopeStatus.blessed_hosts || {}).map(([host, ip]) => (
                        <span key={host} class="blessed-host-chip">
                          {host} → {ip}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div class="settings-row">
                  <input
                    class="field-input"
                    type="text"
                    placeholder="Disable prefix (e.g. payloads.hash_crack. or exact id)"
                    value={disablePrefixInput}
                    onInput={(event) => props.onDisablePrefixChange(event.currentTarget.value)}
                  />
                  <button
                    class="memory-action-button primary"
                    type="button"
                    disabled={scopeBusy || !disablePrefixInput.trim()}
                    onClick={() => props.onDisablePrefix(disablePrefixInput)}
                  >
                    Disable
                  </button>
                </div>

                {(scopeStatus.disabled_tools || []).length > 0 && (
                  <div class="disabled-chips">
                    {scopeStatus.disabled_tools.map((prefix) => (
                      <button
                        key={prefix}
                        type="button"
                        class="disabled-chip"
                        disabled={scopeBusy}
                        onClick={() => props.onEnablePrefix(prefix)}
                        title="Click to re-enable"
                      >
                        {prefix} ×
                      </button>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div class="settings-row">
                <input
                  class="field-input"
                  type="text"
                  placeholder="Scope handle (e.g. acme-lab)"
                  value={scopeHandleInput}
                  onInput={(event) => props.onScopeHandleChange(event.currentTarget.value)}
                />
                <input
                  class="field-input scope-platform-input"
                  type="text"
                  placeholder="platform"
                  value={scopePlatformInput}
                  onInput={(event) => props.onScopePlatformChange(event.currentTarget.value)}
                />
                <button
                  class="memory-action-button primary"
                  type="button"
                  disabled={scopeBusy || !scopeHandleInput.trim()}
                  onClick={props.onArmScope}
                >
                  Arm scope
                </button>
              </div>
            )}

            {registryTools.length > 0 && (
              <div class="tool-toggle-list-wrap">
                <input
                  class="field-input"
                  type="text"
                  placeholder={`Filter ${registryTools.length} registered tools…`}
                  value={toolFilter}
                  onInput={(event) => props.onToolFilterChange(event.currentTarget.value)}
                />
                <ul class="tool-toggle-list">
                  {filteredTools.slice(0, 60).map((tool) => (
                    <li
                      class={`tool-toggle-item ${tool.disabled ? 'is-disabled' : ''}`}
                      key={tool.tool_id}
                    >
                      <div class="tool-toggle-info">
                        <code>{tool.tool_id}</code>
                        {tool.description && <span>{tool.description}</span>}
                      </div>
                      {scopeStatus?.armed && (
                        <button
                          class="remember-button"
                          type="button"
                          disabled={scopeBusy}
                          onClick={() =>
                            tool.disabled && tool.matched_prefix
                              ? props.onEnablePrefix(tool.matched_prefix)
                              : props.onDisablePrefix(tool.tool_id)
                          }
                        >
                          {tool.disabled ? 'Enable' : 'Disable'}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </>
      ) : (
        <div class="settings-card settings-card-muted">
          <div class="connection-heading">
            <div>
              <p class="section-label">EMBED, SCOPE &amp; TOOL DISABLING</p>
              <h2>Operator unlock required</h2>
            </div>
            <span class="coming-soon">LOCKED</span>
          </div>
          <p class="settings-copy">
            Unlock <code>OPERATOR_API_KEY</code> above to configure runtime embed overrides,
            re-index the registry, manage armed scope rules, and toggle tool disabling.
          </p>
        </div>
      )}
    </section>
  )
}
