import { useState } from 'react'
import { apiFetch } from '../api.js'

const EMPTY_FORM = { rule: '', resource: '*', owner: '', reason: '', expiresAt: '' }

/**
 * Manages scoped, expiring waivers with required owner, reason, and expiry date.
 */
export function WaiversTab({ waivers, team, onReload, onError, onSuccess }) {
  const [form, setForm] = useState(EMPTY_FORM)
  const [busy, setBusy] = useState(false)

  async function createWaiver(event) {
    event.preventDefault()
    onError('')
    onSuccess('')

    const parsedExpiry = new Date(form.expiresAt)
    if (!form.expiresAt || Number.isNaN(parsedExpiry.getTime())) {
      onError('Enter a valid future expiry date and time.')
      return
    }

    setBusy(true)
    try {
      const response = await apiFetch('/api/waivers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...form,
          team,
          expiresAt: parsedExpiry.toISOString(),
        }),
      })
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not create waiver. Check owner, reason, and future expiry (<= 365 days).')
      }
      setForm(EMPTY_FORM)
      await onReload()
      onSuccess(`Waiver added for rule "${form.rule.trim()}".`)
    } catch (err) {
      onError(err.message || 'Could not create waiver.')
    } finally {
      setBusy(false)
    }
  }

  async function revokeWaiver(id) {
    onError('')
    onSuccess('')
    try {
      const response = await apiFetch(`/api/waivers/${id}`, { method: 'DELETE' })
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not revoke waiver.')
      }
      await onReload()
      onSuccess('Waiver revoked.')
    } catch (err) {
      onError(err.message || 'Could not revoke waiver.')
    }
  }

  return (
    <section>
      <h1>Active waivers</h1>

      <form className="waiver-form" onSubmit={createWaiver}>
        <label className="field" htmlFor="waiver-rule-input">
          <span className="field-label">Rule ID</span>
          <input
            id="waiver-rule-input"
            required
            value={form.rule}
            onChange={(e) => setForm({ ...form, rule: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="waiver-resource-input">
          <span className="field-label">Resource (or * for all)</span>
          <input
            id="waiver-resource-input"
            required
            value={form.resource}
            onChange={(e) => setForm({ ...form, resource: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="waiver-owner-input">
          <span className="field-label">Owner</span>
          <input
            id="waiver-owner-input"
            required
            value={form.owner}
            onChange={(e) => setForm({ ...form, owner: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="waiver-reason-input">
          <span className="field-label">Reason</span>
          <input
            id="waiver-reason-input"
            required
            value={form.reason}
            onChange={(e) => setForm({ ...form, reason: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="waiver-expiry-input">
          <span className="field-label">Expiry date</span>
          <input
            id="waiver-expiry-input"
            required
            type="datetime-local"
            aria-label="Expiry"
            value={form.expiresAt}
            onChange={(e) => setForm({ ...form, expiresAt: e.target.value })}
          />
        </label>

        <div className="field">
          <span className="field-label" aria-hidden="true">&nbsp;</span>
          <button type="submit" disabled={busy}>{busy ? 'Adding…' : 'Add waiver'}</button>
        </div>
      </form>

      {waivers.length === 0 ? (
        <p className="muted">No active waivers.</p>
      ) : (
        <ul>
          {waivers.map((waiver) => (
            <li key={waiver.id} className="NOT_EVALUATED">
              <strong>{waiver.rule}</strong> on {waiver.resource} (team {waiver.team})
              {' '}— owner: {waiver.owner}, expires: {waiver.expires_at}
              <br />
              Reason: {waiver.reason}{' '}
              <button type="button" onClick={() => revokeWaiver(waiver.id)}>Revoke</button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
