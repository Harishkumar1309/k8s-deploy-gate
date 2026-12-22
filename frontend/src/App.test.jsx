import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { App } from './App.jsx'

function jsonResponse(body, status = 200) {
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    json: () => Promise.resolve(body),
  })
}

describe('Deployment Risk UI smoke tests', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/')
    document.cookie = 'XSRF-TOKEN=test-csrf-token'
    vi.restoreAllMocks()
  })

  it('shows SSO sign-in screen when OIDC is enabled and user is unauthenticated', async () => {
    global.fetch = vi.fn(() =>
      jsonResponse({
        oidcEnabled: true,
        authenticated: false,
        loginUrl: '/oauth2/authorization/oidc',
        teams: [],
        admin: false,
      })
    )

    render(<App />)

    const link = await screen.findByRole('link', { name: /Sign in with SSO \(OIDC\)/i })
    expect(link).toHaveAttribute('href', '/oauth2/authorization/oidc')
    expect(document.title).toBe('Sign in — Deployment Risk Check')
    expect(screen.getByRole('link', { name: 'support@k8s-risk.local' })).toHaveAttribute(
      'href',
      'mailto:support@k8s-risk.local'
    )
    expect(screen.getByText(new RegExp(`© ${new Date().getFullYear()} Deployment Risk Check`))).toBeInTheDocument()
  })

  it('submits a manifest check with CSRF header, updates title, shows success banner, and has no placeholder attributes', async () => {
    const fetchMock = vi.fn((url, options) => {
      if (url === '/api/auth/me') {
        return jsonResponse({ oidcEnabled: true, authenticated: true, actor: 'alice', teams: ['team-a'], admin: false })
      }
      if (url === '/api/analyses' && options?.method === 'POST') {
        return jsonResponse({
          id: 'analysis-1',
          name: 'web upload',
          team: 'team-a',
          k8sVersion: '1.32',
          verdict: 'BLOCK',
          score: 40,
          checks: [{ name: 'YAML parsing', status: 'PASS', detail: 'Parsed cleanly.' }],
          findings: [{ severity: 'CRITICAL', rule: 'privileged', resource: 'Deployment/web', message: 'Do not run privileged containers.' }],
          waivedFindings: [{ severity: 'MEDIUM', rule: 'replicas', resource: 'Deployment/web', message: 'Run at least 2 replicas.', owner: 'alice', reason: 'dev', expiresAt: '2027-01-01T00:00:00Z' }],
        })
      }
      return jsonResponse([])
    })
    global.fetch = fetchMock

    const { container } = render(<App />)

    expect(await screen.findByText('alice')).toBeInTheDocument()
    expect(document.title).toBe('Check — Deployment Risk Check')
    expect(container.querySelectorAll('[placeholder]').length).toBe(0)

    fireEvent.change(screen.getByLabelText('Manifest YAML'), { target: { value: 'apiVersion: apps/v1\nkind: Deployment' } })
    fireEvent.click(screen.getByRole('button', { name: 'Check manifest' }))

    expect(await screen.findByText(/BLOCK, risk score 40 of 100/i)).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent(/Analysis complete: BLOCK \(risk score 40\/100\)/i)
    expect(screen.getByText(/Do not run privileged containers\./i)).toBeInTheDocument()
    expect(screen.getByText(/Waived findings \(1\)/i)).toBeInTheDocument()

    const postCall = fetchMock.mock.calls.find(([url, opts]) => url === '/api/analyses' && opts?.method === 'POST')
    expect(postCall[1].headers['X-XSRF-TOKEN']).toBe('test-csrf-token')
  })

  it('switches across tabs, updates page titles, toggles mobile menu, and handles actions & errors', async () => {
    const fetchMock = vi.fn((url, options) => {
      if (url === '/api/auth/me') {
        return jsonResponse({ oidcEnabled: false, authenticated: false, actor: 'local-dev', teams: ['default'], admin: false })
      }
      if (url === '/api/analyses' && !options?.method) {
        return jsonResponse([
          { id: 'rev-1', name: 'app-v1', team: 'default', verdict: 'PASS', score: 0, k8s_version: '1.32', waived_count: 0, created_at: '2026-12-22T00:00:00Z', created_by: 'local-dev' },
          { id: 'rev-2', name: 'app-v2', team: 'default', verdict: 'BLOCK', score: 40, k8s_version: '1.32', waived_count: 0, created_at: '2026-12-22T00:05:00Z', created_by: 'local-dev' },
        ])
      }
      if (url.startsWith('/api/analyses/compare?')) {
        return jsonResponse({
          baseVerdict: 'PASS',
          targetVerdict: 'BLOCK',
          baseScore: 0,
          targetScore: 40,
          scoreDelta: 40,
          added: [{ severity: 'CRITICAL', rule: 'privileged', resource: 'Deployment/app', message: 'Privileged container.' }],
          resolved: [],
          severityChanged: [],
          unchangedCount: 0,
        })
      }
      if (url === '/api/simulations' && !options?.method) {
        return jsonResponse([
          { id: 'sim-1', name: 'rollout-test', team: 'default', status: 'PASSED', namespace_name: 'sim-abc', summary: 'Healthy rollout.' },
        ])
      }
      if (url === '/api/waivers' && !options?.method) {
        return jsonResponse([
          { id: 'w-1', rule: 'replicas', resource: '*', team: 'default', owner: 'alice', reason: 'test window', expires_at: '2027-01-01T00:00:00Z' },
        ])
      }
      if (url === '/api/waivers/w-1' && options?.method === 'DELETE') {
        return jsonResponse({ id: 'w-1', revoked: true })
      }
      if (url === '/api/audit') {
        return jsonResponse({ message: 'Audit service unavailable' }, 500)
      }
      return jsonResponse({})
    })
    global.fetch = fetchMock

    render(<App />)
    await screen.findByText(/local-dev \(local dev\)/i)

    // Mobile menu toggle updates aria-expanded
    const toggle = screen.getByRole('button', { name: /Menu: Check/i })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')

    // History + revision comparison
    fireEvent.click(screen.getByRole('button', { name: 'History' }))
    expect(document.title).toBe('History — Deployment Risk Check')
    expect(await screen.findByText(/PASS \(0\) — app-v1/i)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Base revision'), { target: { value: 'rev-1' } })
    fireEvent.change(screen.getByLabelText('Target revision'), { target: { value: 'rev-2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Compare' }))
    expect(await screen.findByText(/Comparison: PASS \(0\) → BLOCK \(40\)/i)).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent(/Compared revisions/i)

    // Simulations
    fireEvent.click(screen.getByRole('button', { name: 'Simulations' }))
    expect(document.title).toBe('Simulations — Deployment Risk Check')
    expect(await screen.findByText(/rollout-test/i)).toBeInTheDocument()

    // Waivers + revoke sends CSRF token and shows success banner
    fireEvent.click(screen.getByRole('button', { name: 'Waivers' }))
    expect(document.title).toBe('Waivers — Deployment Risk Check')
    expect(await screen.findByText(/test window/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    await waitFor(() => {
      const delCall = fetchMock.mock.calls.find(([url, opts]) => url === '/api/waivers/w-1' && opts?.method === 'DELETE')
      expect(delCall).toBeTruthy()
      expect(delCall[1].headers['X-XSRF-TOKEN']).toBe('test-csrf-token')
    })
    expect(await screen.findByRole('status')).toHaveTextContent(/Waiver revoked\./i)

    // Audit log displays real error banner on HTTP 500
    fireEvent.click(screen.getByRole('button', { name: 'Audit log' }))
    expect(document.title).toBe('Audit log — Deployment Risk Check')
    expect(await screen.findByRole('alert')).toHaveTextContent(/Audit service unavailable/i)

    // Clickable brand logo navigates back to Check
    fireEvent.click(screen.getByRole('link', { name: /Deployment Risk Check/i }))
    expect(document.title).toBe('Check — Deployment Risk Check')
    expect(await screen.findByRole('heading', { name: /Check a deployment before it ships/i })).toBeInTheDocument()
  })

  it('renders a custom 404 page for unknown paths and returns home via link', async () => {
    window.history.replaceState({}, '', '/missing-route')
    global.fetch = vi.fn(() =>
      jsonResponse({ oidcEnabled: false, authenticated: false, actor: 'local-dev', teams: ['default'], admin: false })
    )

    render(<App />)

    expect(await screen.findByRole('heading', { name: /Page not found/i })).toBeInTheDocument()
    expect(document.title).toBe('Page Not Found — Deployment Risk Check')

    fireEvent.click(screen.getByRole('link', { name: /Back to Check/i }))
    expect(await screen.findByRole('heading', { name: /Check a deployment before it ships/i })).toBeInTheDocument()
    expect(window.location.pathname).toBe('/')
  })
})
