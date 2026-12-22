import { useCallback, useEffect, useState } from 'react'
import { apiFetch } from './api.js'
import { AuditTab } from './components/AuditTab.jsx'
import { CheckTab } from './components/CheckTab.jsx'
import { HistoryTab } from './components/HistoryTab.jsx'
import { NotFoundPage } from './components/NotFoundPage.jsx'
import { SimulationsTab } from './components/SimulationsTab.jsx'
import { WaiversTab } from './components/WaiversTab.jsx'

const ROUTES = [
  { id: 'check', path: '/', label: 'Check', title: 'Check — Deployment Risk Check' },
  { id: 'history', path: '/history', label: 'History', title: 'History — Deployment Risk Check' },
  { id: 'simulations', path: '/simulations', label: 'Simulations', title: 'Simulations — Deployment Risk Check' },
  { id: 'waivers', path: '/waivers', label: 'Waivers', title: 'Waivers — Deployment Risk Check' },
  { id: 'audit', path: '/audit', label: 'Audit log', title: 'Audit log — Deployment Risk Check' },
]

function resolveRoute(pathname) {
  const clean = (pathname || '/').replace(/\/+$/, '') || '/'
  if (clean === '/' || clean === '/check') return 'check'
  const matched = ROUTES.find((route) => route.path === clean)
  return matched ? matched.id : 'not-found'
}

function BrandLogo() {
  return (
    <svg
      className="brand-logo"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  )
}

/**
 * Top-level application shell responsible for session bootstrap, client-side routing,
 * mobile navigation menu, status banners, footer links, and lazy-loading tab data.
 */
export function App() {
  const [me, setMe] = useState(null)
  const [team, setTeam] = useState('')
  const [k8sVersion, setK8sVersion] = useState('1.32')
  const [report, setReport] = useState(null)
  const [history, setHistory] = useState([])
  const [waivers, setWaivers] = useState([])
  const [audit, setAudit] = useState([])
  const [simulations, setSimulations] = useState([])
  const [tab, setTab] = useState(() => resolveRoute(window.location.pathname))
  const [menuOpen, setMenuOpen] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const showError = useCallback((message) => {
    setError(message)
    if (message) setSuccess('')
  }, [])

  const showSuccess = useCallback((message) => {
    setSuccess(message)
    if (message) setError('')
  }, [])

  const loadList = useCallback(async (url, setter, label) => {
    try {
      const response = await apiFetch(url)
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || `Could not load ${label} (HTTP ${response.status}).`)
      }
      setter(await response.json())
      return true
    } catch (err) {
      showError(err.message || `Could not load ${label}. Confirm the API is reachable.`)
      return false
    }
  }, [showError])

  const loadHistory = useCallback(() => loadList('/api/analyses', setHistory, 'analysis history'), [loadList])
  const loadWaivers = useCallback(() => loadList('/api/waivers', setWaivers, 'waivers'), [loadList])
  const loadAudit = useCallback(() => loadList('/api/audit', setAudit, 'audit log'), [loadList])
  const loadSimulations = useCallback(() => loadList('/api/simulations', setSimulations, 'simulations'), [loadList])

  const fetchTabData = useCallback((targetTab) => {
    if (targetTab === 'history') loadHistory()
    else if (targetTab === 'simulations') loadSimulations()
    else if (targetTab === 'waivers') loadWaivers()
    else if (targetTab === 'audit') loadAudit()
  }, [loadHistory, loadSimulations, loadWaivers, loadAudit])

  useEffect(() => {
    fetch('/api/auth/me')
      .then((res) => {
        if (!res.ok) throw new Error(`API returned HTTP ${res.status}.`)
        return res.json()
      })
      .then((data) => {
        setMe(data)
        if (data.teams?.length) {
          setTeam(data.teams[0])
        }
        if (!data.oidcEnabled || data.authenticated) {
          fetchTabData(resolveRoute(window.location.pathname))
        }
      })
      .catch(() => showError('Could not reach the API.'))
  }, [fetchTabData, showError])

  useEffect(() => {
    const onPopState = () => {
      const next = resolveRoute(window.location.pathname)
      setTab(next)
      setMenuOpen(false)
      setError('')
      setSuccess('')
      fetchTabData(next)
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [fetchTabData])

  useEffect(() => {
    if (me && me.oidcEnabled && !me.authenticated) {
      document.title = 'Sign in — Deployment Risk Check'
      return
    }
    const route = ROUTES.find((item) => item.id === tab)
    document.title = route ? route.title : 'Page Not Found — Deployment Risk Check'
  }, [me, tab])

  function navigateTo(nextTab) {
    const route = ROUTES.find((item) => item.id === nextTab) || ROUTES[0]
    if (window.location.pathname !== route.path) {
      window.history.pushState({}, '', route.path)
    }
    setTab(route.id)
    setMenuOpen(false)
    setError('')
    setSuccess('')
    fetchTabData(route.id)
  }

  async function viewAnalysis(id) {
    setError('')
    setSuccess('')
    try {
      const response = await apiFetch(`/api/analyses/${id}`)
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not load analysis detail.')
      }
      setReport(await response.json())
      if (window.location.pathname !== '/') {
        window.history.pushState({}, '', '/')
      }
      setTab('check')
      setMenuOpen(false)
      showSuccess('Loaded analysis report.')
    } catch (err) {
      showError(err.message || 'Could not load analysis detail.')
    }
  }

  async function logout() {
    try {
      const response = await apiFetch('/api/auth/logout', { method: 'POST' })
      if (!response.ok) {
        throw new Error(`Sign out failed (HTTP ${response.status}).`)
      }
      window.location.assign('/')
    } catch (err) {
      showError(err.message || 'Could not sign out. Try again.')
    }
  }

  const currentYear = new Date().getFullYear()
  const activeRoute = ROUTES.find((item) => item.id === tab)

  if (me && me.oidcEnabled && !me.authenticated) {
    return (
      <main>
        <header className="app-header">
          <a
            className="brand-link"
            href="/"
            onClick={(e) => {
              e.preventDefault()
              window.location.assign('/')
            }}
          >
            <BrandLogo />
            <span>Deployment Risk Check</span>
          </a>
        </header>

        <section>
          <h1>Sign in required</h1>
          <p>Sign in with your organization identity provider to continue.</p>
          <a className="btn" href={me.loginUrl || '/oauth2/authorization/oidc'}>
            Sign in with SSO (OIDC)
          </a>
        </section>

        <footer className="app-footer">
          <div className="footer-links">
            <a href="/api/health">API health</a>
            <a href="mailto:support@k8s-risk.local">support@k8s-risk.local</a>
          </div>
          <span className="muted">© {currentYear} Deployment Risk Check</span>
        </footer>
      </main>
    )
  }

  return (
    <main>
      <header className="app-header">
        <a
          className="brand-link"
          href="/"
          onClick={(e) => {
            e.preventDefault()
            navigateTo('check')
          }}
        >
          <BrandLogo />
          <span>Deployment Risk Check</span>
        </a>

        <div className="header-meta">
          {me?.teams?.length > 0 && (
            <label>
              Team{' '}
              <select aria-label="Team" value={team} onChange={(e) => setTeam(e.target.value)}>
                {me.teams.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </label>
          )}
          {me?.actor && (
            <span className="muted">
              {me.actor}{me.oidcEnabled ? '' : ' (local dev)'}
            </span>
          )}
          {me?.oidcEnabled && me?.authenticated && (
            <button type="button" onClick={logout}>Sign out</button>
          )}
        </div>
      </header>

      <nav className="nav-bar" aria-label="Primary navigation">
        <button
          type="button"
          className="menu-toggle"
          aria-expanded={menuOpen}
          aria-controls="primary-nav"
          onClick={() => setMenuOpen((open) => !open)}
        >
          <span>Menu{activeRoute ? `: ${activeRoute.label}` : ''}</span>
          <span aria-hidden="true">{menuOpen ? '✕' : '☰'}</span>
        </button>

        <div id="primary-nav" className={`tabs${menuOpen ? ' is-open' : ''}`}>
          {ROUTES.map((route) => (
            <button
              key={route.id}
              type="button"
              onClick={() => navigateTo(route.id)}
              aria-pressed={tab === route.id}
            >
              {route.label}
            </button>
          ))}
        </div>
      </nav>

      {error && (
        <div className="banner banner-error" role="alert">
          <span>{error}</span>
          <button type="button" className="banner-close" aria-label="Dismiss error" onClick={() => setError('')}>
            Dismiss
          </button>
        </div>
      )}

      {success && (
        <div className="banner banner-success" role="status">
          <span>{success}</span>
          <button type="button" className="banner-close" aria-label="Dismiss message" onClick={() => setSuccess('')}>
            Dismiss
          </button>
        </div>
      )}

      {tab === 'check' && (
        <CheckTab
          team={team}
          k8sVersion={k8sVersion}
          onK8sVersionChange={setK8sVersion}
          report={report}
          onReportChange={setReport}
          onError={showError}
          onSuccess={showSuccess}
        />
      )}

      {tab === 'history' && (
        <HistoryTab
          history={history}
          onViewAnalysis={viewAnalysis}
          onError={showError}
          onSuccess={showSuccess}
        />
      )}

      {tab === 'simulations' && (
        <SimulationsTab
          simulations={simulations}
          team={team}
          k8sVersion={k8sVersion}
          onReload={loadSimulations}
          onError={showError}
          onSuccess={showSuccess}
        />
      )}

      {tab === 'waivers' && (
        <WaiversTab
          waivers={waivers}
          team={team}
          onReload={loadWaivers}
          onError={showError}
          onSuccess={showSuccess}
        />
      )}

      {tab === 'audit' && <AuditTab entries={audit} />}

      {tab === 'not-found' && <NotFoundPage onGoHome={() => navigateTo('check')} />}

      <footer className="app-footer">
        <nav className="footer-links" aria-label="Footer navigation">
          {ROUTES.map((route) => (
            <a
              key={route.id}
              href={route.path}
              onClick={(e) => {
                e.preventDefault()
                navigateTo(route.id)
              }}
            >
              {route.label}
            </a>
          ))}
          <a href="/api/health">API health</a>
          <a href="/api/analyses/versions">Supported versions</a>
          <a href="mailto:support@k8s-risk.local">support@k8s-risk.local</a>
        </nav>
        <span className="muted">© {currentYear} Deployment Risk Check</span>
      </footer>
    </main>
  )
}
