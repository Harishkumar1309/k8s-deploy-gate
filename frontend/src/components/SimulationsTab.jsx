import { useState } from 'react'
import { apiFetch, formatLabel, simulationListClass } from '../api.js'

function parseEvents(eventsJson) {
  if (!eventsJson) return []
  try {
    const parsed = JSON.parse(eventsJson)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

/**
 * Queues disposable-cluster rollout/rollback simulations and inspects step-by-step events.
 */
export function SimulationsTab({ simulations, team, k8sVersion, onReload, onError, onSuccess }) {
  const [simDetail, setSimDetail] = useState(null)
  const [form, setForm] = useState({ name: '', baselineYaml: '', candidateYaml: '' })
  const [busy, setBusy] = useState(false)

  async function viewSimulation(id) {
    try {
      const response = await apiFetch(`/api/simulations/${id}`)
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not load simulation details.')
      }
      setSimDetail(await response.json())
    } catch (err) {
      onError(err.message || 'Could not load simulation details.')
    }
  }

  async function runSimulation(event) {
    event.preventDefault()
    onError('')
    onSuccess('')
    setSimDetail(null)
    setBusy(true)

    try {
      const response = await apiFetch('/api/simulations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, team, k8sVersion }),
      })
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not queue simulation.')
      }
      const created = await response.json()
      await onReload()
      if (created.id) {
        await viewSimulation(created.id)
      }
      if (created.status === 'REJECTED') {
        onError(`Simulation rejected: ${created.summary || 'Policy check failed.'}`)
      } else {
        onSuccess(`Simulation queued (${formatLabel(created.status)}).`)
      }
    } catch (err) {
      onError(err.message || 'Could not queue simulation.')
    } finally {
      setBusy(false)
    }
  }

  async function refreshList() {
    const ok = await onReload()
    if (simDetail?.id) {
      await viewSimulation(simDetail.id)
    }
    if (ok) {
      onSuccess('Simulations refreshed.')
    }
  }

  const detailEvents = parseEvents(simDetail?.events_json)

  return (
    <section>
      <h1>Disposable cluster simulations</h1>

      <form onSubmit={runSimulation}>
        <label className="field" htmlFor="sim-name-input">
          <span className="field-label">Simulation name</span>
          <input
            id="sim-name-input"
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="sim-baseline-input">
          <span className="field-label">Baseline YAML</span>
          <textarea
            id="sim-baseline-input"
            aria-label="Baseline YAML"
            value={form.baselineYaml}
            onChange={(e) => setForm({ ...form, baselineYaml: e.target.value })}
          />
        </label>

        <label className="field" htmlFor="sim-candidate-input">
          <span className="field-label">Candidate YAML</span>
          <textarea
            id="sim-candidate-input"
            aria-label="Candidate YAML"
            value={form.candidateYaml}
            onChange={(e) => setForm({ ...form, candidateYaml: e.target.value })}
          />
        </label>

        <div className="tabs">
          <button
            type="submit"
            disabled={busy || !form.baselineYaml.trim() || !form.candidateYaml.trim()}
          >
            {busy ? 'Queueing…' : 'Run simulation'}
          </button>
          <button type="button" onClick={refreshList}>
            Refresh
          </button>
        </div>
      </form>

      {simDetail && (
        <section>
          <h2>{simDetail.name} — {formatLabel(simDetail.status)}</h2>
          <p>{simDetail.summary}</p>
          {detailEvents.length > 0 && (
            <ul>
              {detailEvents.map((ev, idx) => (
                <li key={idx} className={simulationListClass(ev.status)}>
                  <strong>{ev.step}: {formatLabel(ev.status)}</strong> — {ev.message}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {simulations.length === 0 ? (
        <p className="muted">No simulations queued yet.</p>
      ) : (
        <ul>
          {simulations.map((sim) => (
            <li key={sim.id} className={simulationListClass(sim.status)}>
              <strong>{formatLabel(sim.status)} — {sim.name}</strong>
              {' '}· team {sim.team} · {sim.namespace_name || 'none'}
              <br />
              <span className="muted">{sim.summary}</span>
              <br />
              <button type="button" onClick={() => viewSimulation(sim.id)}>View details</button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
