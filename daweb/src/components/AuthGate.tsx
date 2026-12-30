export type AuthGateState = 'loading' | 'unconfigured' | 'locked' | 'authenticated' | 'offline'

type Props = {
  authState: AuthGateState
  authMode: 'tiered' | 'unified'
  loginUsername: string
  loginPassword: string
  loginError: string
  loginBusy: boolean
  onUsernameChange: (val: string) => void
  onPasswordChange: (val: string) => void
  onDismissError: () => void
  onSubmit: () => void
  onRetry: () => void
}

export function AuthGate({
  authState,
  authMode,
  loginUsername,
  loginPassword,
  loginError,
  loginBusy,
  onUsernameChange,
  onPasswordChange,
  onDismissError,
  onSubmit,
  onRetry,
}: Props) {
  const unified = authMode === 'unified'
  return (
    <div class="auth-gate">
      <div class="auth-card">
        <div class="brand auth-brand">
          <span class="brand-mark">DA</span>
          <span>
            <strong>daHARNESS</strong>
            <small>LOCAL CONTROL PLANE · TUI</small>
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
            <button class="memory-action-button primary auth-submit" onClick={onRetry}>
              Retry connection
            </button>
          </>
        ) : authState === 'unconfigured' ? (
          <>
            <h1 class="auth-title">Login not configured</h1>
            <p class="auth-copy">
              {unified ? (
                <>
                  <code>DAWEB_AUTH_MODE=unified</code> requires <code>OPERATOR_API_KEY</code>{' '}
                  (distinct from <code>GATEWAY_API_KEY</code>) in your <code>.env</code>, then
                  restart <code>api_gateway.py</code>.
                </>
              ) : (
                <>
                  Set <code>DAWEB_PASSWORD</code> or <code>DAWEB_PASSWORD_HASH</code> (and
                  optionally <code>DAWEB_USERNAME</code>, default <code>operator</code>) in your{' '}
                  <code>.env</code>, then restart <code>api_gateway.py</code>.
                </>
              )}
            </p>
            <button class="memory-action-button primary auth-submit" onClick={onRetry}>
              Recheck status
            </button>
          </>
        ) : (
          <form
            class="auth-form"
            onSubmit={(event) => {
              event.preventDefault()
              onSubmit()
            }}
          >
            <h1 class="auth-title">{unified ? 'Unlock workbench' : 'Sign in'}</h1>
            <p class="auth-copy">
              {unified ? (
                <>
                  Unified mode: enter <code>OPERATOR_API_KEY</code> to unlock the full TUI via a
                  short-TTL <code>HttpOnly</code> cookie.
                </>
              ) : (
                <>
                  Session state is stored in an <code>HttpOnly</code> cookie across tabs. Operator
                  controls unlock separately inside Settings.
                </>
              )}
            </p>

            {loginError && (
              <div class="error-banner" role="alert">
                <span>{loginError}</span>
                <button type="button" onClick={onDismissError} aria-label="Dismiss error">
                  ×
                </button>
              </div>
            )}

            {!unified && (
              <>
                <label class="field-label" for="login-username">
                  Username
                </label>
                <input
                  id="login-username"
                  class="field-input"
                  type="text"
                  value={loginUsername}
                  onInput={(event) => onUsernameChange(event.currentTarget.value)}
                  autocomplete="username"
                />
              </>
            )}

            <label class="field-label" for="login-password">
              {unified ? 'OPERATOR_API_KEY' : 'Password'}
            </label>
            <input
              id="login-password"
              class="field-input"
              type="password"
              placeholder={unified ? 'OPERATOR_API_KEY' : 'DAWEB_PASSWORD'}
              value={loginPassword}
              onInput={(event) => onPasswordChange(event.currentTarget.value)}
              autocomplete="current-password"
            />

            <button
              class="memory-action-button primary auth-submit"
              type="submit"
              disabled={loginBusy || !loginPassword}
            >
              {loginBusy ? 'Verifying…' : unified ? 'Unlock' : 'Sign in'}
            </button>
          </form>
        )}
      </div>
    </div>
  )
}
