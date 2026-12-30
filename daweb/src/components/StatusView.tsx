import { useState } from 'preact/hooks'
import type {
  CodemodeStats,
  EngagementStatusView,
  FindingsResponse,
  JobsResponse,
  ScopeStatusView,
  UnknownsResponse,
} from '../bridge.ts'

type Props = {
  operatorUnlocked: boolean
  scopeStatus: ScopeStatusView | null
  engagement: EngagementStatusView | null
  codemodeStats: CodemodeStats | null
  findings: FindingsResponse | null
  unknowns: UnknownsResponse | null
  jobs: JobsResponse | null
  error: string
  onRefresh: () => void
  onOpenSettings: () => void
}

function formatStarted(ts: number): string {
  if (!Number.isFinite(ts) || ts <= 0) return '—'
  try {
    return new Date(ts * 1000).toLocaleTimeString([], { hour12: false })
  } catch {
    return String(ts)
  }
}

export function StatusView({
  operatorUnlocked,
  scopeStatus,
  engagement,
  codemodeStats,
  findings,
  unknowns,
  jobs,
  error,
  onRefresh,
  onOpenSettings,
}: Props) {
  const [showClosedFindings, setShowClosedFindings] = useState(false)
  const [showClosedUnknowns, setShowClosedUnknowns] = useState(false)

  const current = engagement?.current || null
  const engSlug =
    current && typeof current.slug === 'string' && current.slug ? current.slug : 'none'

  const visibleFindings = (findings?.findings || []).filter((f) =>
    showClosedFindings ? true : f.status === 'open',
  )
  const visibleUnknowns = (unknowns?.unknowns || []).filter((u) =>
    showClosedUnknowns ? true : u.status === 'open',
  )

  return (
    <section class="settings-panel status-panel">
      <div class="settings-card">
        <div class="connection-heading">
          <div>
            <p class="section-label">LIVE TELEMETRY</p>
            <h2>Hunt &amp; Runtime Status</h2>
          </div>
          <button type="button" class="tui-chip" onClick={onRefresh}>
            refresh ↻
          </button>
        </div>

        {error && (
          <div class="error-banner" role="alert">
            <span>{error}</span>
          </div>
        )}

        <div class="stat-grid">
          <div class="stat-box">
            <span class="section-label">SCOPE</span>
            <strong class={scopeStatus?.armed ? 'accent-text' : ''}>
              {scopeStatus?.armed ? `ARMED · ${scopeStatus.handle || '?'}` : 'LAB (disarmed)'}
            </strong>
            <small>
              {scopeStatus
                ? `${Object.keys(scopeStatus.allowlist || {}).length} IPs · ${scopeStatus.disabled_count ?? 0} disabled tools`
                : operatorUnlocked
                  ? 'loading…'
                  : 'unlock operator'}
            </small>
          </div>
          <div class="stat-box">
            <span class="section-label">ENGAGEMENT</span>
            <strong>{engSlug}</strong>
            <small>
              {engagement?.db?.connected
                ? 'journal connected'
                : engagement?.db?.reason || 'journal offline'}
            </small>
          </div>
          <div class="stat-box">
            <span class="section-label">QUICKJS POOL</span>
            <strong>
              {codemodeStats
                ? `${codemodeStats.active_cells} / ${codemodeStats.max_workers} active`
                : 'offline'}
            </strong>
            <small>
              {codemodeStats
                ? `queued ${codemodeStats.queued_cells} · logs ${codemodeStats.stored_logs} · ${codemodeStats.supervisor_alive ? 'supervisor up' : 'idle'}`
                : 'stats unavailable'}
            </small>
          </div>
        </div>

        {operatorUnlocked && (
          <div class="stat-grid mt-12">
            <div class="stat-box">
              <span class="section-label">FINDINGS</span>
              <strong class={(findings?.open_count ?? 0) > 0 ? 'accent-text' : ''}>
                {findings ? `${findings.open_count} open / ${findings.total} total` : '—'}
              </strong>
              <small>{findings?.error || 'ids.db findings ledger'}</small>
            </div>
            <div class="stat-box">
              <span class="section-label">UNKNOWNS</span>
              <strong>
                {unknowns ? `${unknowns.open_count} open / ${unknowns.total} total` : '—'}
              </strong>
              <small>{unknowns?.error || 'ids.db unknowns ledger'}</small>
            </div>
            <div class="stat-box">
              <span class="section-label">JOBS</span>
              <strong class={(jobs?.stats.running ?? 0) > 0 ? 'accent-text' : ''}>
                {jobs ? `${jobs.stats.running} running / ${jobs.stats.total} total` : '—'}
              </strong>
              <small>{jobs?.error || 'background job store'}</small>
            </div>
          </div>
        )}

        {!operatorUnlocked && (
          <p class="settings-copy mt-12">
            Unlock operator controls in{' '}
            <button type="button" class="tui-chip" onClick={onOpenSettings}>
              Cfg
            </button>{' '}
            to view armed scope allowlists, journal history, findings, unknowns, and jobs.
          </p>
        )}
      </div>

      {operatorUnlocked && (
        <>
          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">FINDINGS LEDGER</p>
                <h2>
                  Findings ({visibleFindings.length}
                  {showClosedFindings ? '' : ' open'})
                </h2>
              </div>
              <button
                type="button"
                class={`tui-chip ${showClosedFindings ? 'active' : ''}`}
                onClick={() => setShowClosedFindings((v) => !v)}
              >
                {showClosedFindings ? 'all' : 'open only'}
              </button>
            </div>
            {findings?.error && <p class="settings-copy">{findings.error}</p>}
            {visibleFindings.length === 0 ? (
              <p class="tui-muted">No matching findings recorded.</p>
            ) : (
              <div class="ledger-list">
                {visibleFindings.map((f) => (
                  <details class="ledger-row" key={f.id}>
                    <summary class="ledger-summary">
                      <span class="ledger-id">{f.id}</span>
                      <span class={`sev-badge sev-${f.severity.toLowerCase()}`}>{f.severity}</span>
                      <span class="ledger-title">{f.title}</span>
                      <span class="tui-mini-badge">{f.status}</span>
                      <span class="ledger-meta">{f.asset}</span>
                    </summary>
                    <div class="ledger-body">
                      {f.cwe && (
                        <p class="tui-muted">
                          CWE: <code>{f.cwe}</code> · {f.ts}
                        </p>
                      )}
                      {f.tool_chain && f.tool_chain.length > 0 && (
                        <p class="tui-muted">
                          Chain: <code>{f.tool_chain.join(' → ')}</code>
                        </p>
                      )}
                      {f.evidence && Object.keys(f.evidence).length > 0 && (
                        <pre class="qjs-pre">{JSON.stringify(f.evidence, null, 2)}</pre>
                      )}
                      {f.repro && f.repro.length > 0 && (
                        <pre class="qjs-pre">{f.repro.join('\n')}</pre>
                      )}
                      {f.closed_reason && (
                        <p class="tui-muted">
                          Closed ({f.closed_by || '—'}): {f.closed_reason}
                        </p>
                      )}
                    </div>
                  </details>
                ))}
              </div>
            )}
          </div>

          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">UNKNOWNS LEDGER</p>
                <h2>
                  Unknowns ({visibleUnknowns.length}
                  {showClosedUnknowns ? '' : ' open'})
                </h2>
              </div>
              <button
                type="button"
                class={`tui-chip ${showClosedUnknowns ? 'active' : ''}`}
                onClick={() => setShowClosedUnknowns((v) => !v)}
              >
                {showClosedUnknowns ? 'all' : 'open only'}
              </button>
            </div>
            {unknowns?.error && <p class="settings-copy">{unknowns.error}</p>}
            {visibleUnknowns.length === 0 ? (
              <p class="tui-muted">No matching unknowns recorded.</p>
            ) : (
              <div class="ledger-list">
                {visibleUnknowns.map((u) => (
                  <details class="ledger-row" key={u.id}>
                    <summary class="ledger-summary">
                      <span class="ledger-id">{u.id}</span>
                      <span class="tui-mini-badge">{u.domain}</span>
                      <span class="ledger-title">{u.question}</span>
                      <span class="tui-mini-badge">{u.status}</span>
                      {u.asset && <span class="ledger-meta">{u.asset}</span>}
                    </summary>
                    <div class="ledger-body">
                      {u.context && <pre class="qjs-pre">{u.context}</pre>}
                      {(u.resolution || u.resolved_by) && (
                        <p class="tui-muted">
                          Resolution: {u.resolution || '—'}
                          {u.resolved_by ? ` (via ${u.resolved_by})` : ''}
                        </p>
                      )}
                    </div>
                  </details>
                ))}
              </div>
            )}
          </div>

          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">BACKGROUND JOBS</p>
                <h2>Jobs ({jobs?.jobs.length ?? 0})</h2>
              </div>
              {(jobs?.stats.running ?? 0) > 0 && (
                <span class="coming-soon">{jobs?.stats.running} RUNNING</span>
              )}
            </div>
            {jobs?.error && <p class="settings-copy">{jobs.error}</p>}
            {!jobs || jobs.jobs.length === 0 ? (
              <p class="tui-muted">No background jobs recorded.</p>
            ) : (
              <div class="ledger-list">
                {jobs.jobs.map((j) => (
                  <div
                    class={`ledger-row ledger-static ${j.status === 'running' ? 'is-running' : ''}`}
                    key={j.job_id}
                  >
                    <span class="ledger-id">{j.job_id}</span>
                    <span class={`tui-mini-badge ${j.status === 'running' ? 'badge-live' : ''}`}>
                      {j.status}
                    </span>
                    {j.timed_out && <span class="sev-badge sev-p1">TIMEOUT</span>}
                    <span class="ledger-title">{j.tool}</span>
                    <span class="ledger-meta">
                      {j.agent_id} · {formatStarted(j.started)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div class="settings-card">
            <div class="connection-heading">
              <div>
                <p class="section-label">ENGAGEMENT JOURNAL</p>
                <h2>Recent Entries ({engagement?.history.length ?? 0})</h2>
              </div>
            </div>
            {engagement?.history_error && (
              <p class="settings-copy">{engagement.history_error}</p>
            )}
            {!engagement || engagement.history.length === 0 ? (
              <p class="tui-muted">No journal entries recorded yet.</p>
            ) : (
              <div class="journal-list">
                {engagement.history.slice(0, 40).map((row, idx) => (
                  <div class="journal-row" key={String(row.id ?? idx)}>
                    <pre class="qjs-pre">{JSON.stringify(row, null, 2)}</pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  )
}
