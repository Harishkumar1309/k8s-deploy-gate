/**
 * Shared constants, status formatting, and CSRF-aware fetch helper for the UI.
 */

export const K8S_VERSIONS = ['1.29', '1.30', '1.31', '1.32', '1.33']

export function formatLabel(status) {
  return status === 'NOT_EVALUATED' ? 'Not evaluated' : status
}

export function verdictListClass(verdict) {
  if (verdict === 'BLOCK') return 'CRITICAL'
  if (verdict === 'PASS') return 'PASS'
  if (verdict === 'NOT_EVALUATED') return 'NOT_EVALUATED'
  return 'HIGH'
}

export function simulationListClass(status) {
  if (status === 'FAILED' || status === 'REJECTED' || status === 'TIMED_OUT') return 'CRITICAL'
  if (status === 'PASSED') return 'PASS'
  return 'NOT_EVALUATED'
}

function readCookie(name) {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`))
  return match ? decodeURIComponent(match[1]) : ''
}

/**
 * Wraps fetch() to echo Spring Security's XSRF-TOKEN cookie on state-changing requests.
 */
export function apiFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase()
  const headers = { ...(options.headers || {}) }

  if (method !== 'GET' && method !== 'HEAD') {
    const csrfToken = readCookie('XSRF-TOKEN')
    if (csrfToken) {
      headers['X-XSRF-TOKEN'] = csrfToken
    }
  }
  return fetch(url, { ...options, headers })
}
