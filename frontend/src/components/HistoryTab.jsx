import { useState } from 'react'
import { apiFetch, formatLabel, verdictListClass } from '../api.js'

/**
 * Displays past analyses, allows jumping back to full reports, exports JSON/SARIF,
 * and compares any two revisions side-by-side.
 */
export function HistoryTab({ history, onViewAnalysis, onError, onSuccess }) {
  const [baseId, setBaseId] = useState('')
  const [targetId, setTargetId] = useState('')
  const [diff, setDiff] = useState(null)
  const [comparing, setComparing] = useState(false)

  async function compareRevisions() {
    onError('')
    onSuccess('')
    setDiff(null)
    if (!baseId || !targetId) return

    setComparing(true)
    try {
      const url = `/api/analyses/compare?base=${encodeURIComponent(baseId)}&target=${encodeURIComponent(targetId)}`
      const response = await apiFetch(url)
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || 'Could not compare selected revisions.')
      }
      const data = await response.json()
      setDiff(data)
      onSuccess(`Compared revisions: ${data.added.length} added, ${data.resolved.length} resolved.`)
    } catch (err) {
      onError(err.message || 'Could not compare selected revisions.')
    } finally {
      setComparing(false)
    }
  }

  return (
    <section>
      <h1>Analysis history</h1>

      <div className="controls">
        <label className="field">
          <span className="field-label">Base revision</span>
          <select aria-label="Base revision" value={baseId} onChange={(e) => setBaseId(e.target.value)}>
            <option value="">Choose a base revision</option>
            {history.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name} ({item.verdict}, {item.score}) — {item.created_at}
              </option>
            ))}
          </select>
        </label>

        <label className="field">
          <span className="field-label">Target revision</span>
          <select aria-label="Target revision" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
            <option value="">Choose a target revision</option>
            {history.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name} ({item.verdict}, {item.score}) — {item.created_at}
              </option>
            ))}
          </select>
        </label>

        <button type="button" onClick={compareRevisions} disabled={!baseId || !targetId || comparing}>
          {comparing ? 'Comparing…' : 'Compare'}
        </button>
      </div>

      {diff && (
        <section className="diff">
          <h2>
            Comparison: {diff.baseVerdict} ({diff.baseScore}) → {diff.targetVerdict} ({diff.targetScore})
            {' '}[delta {diff.scoreDelta >= 0 ? `+${diff.scoreDelta}` : diff.scoreDelta}]
          </h2>
          <p className="muted">
            Added: {diff.added.length}, Resolved: {diff.resolved.length},
            {' '}Severity changed: {diff.severityChanged.length}, Unchanged: {diff.unchangedCount}
          </p>

          {diff.added.length > 0 && (
            <>
              <h3>Added</h3>
              <ul>
                {diff.added.map((finding, idx) => (
                  <li key={idx} className={finding.severity}>
                    <strong>{finding.severity}: {finding.message}</strong>
                    <br />
                    {finding.resource} ({finding.rule})
                  </li>
                ))}
              </ul>
            </>
          )}

          {diff.resolved.length > 0 && (
            <>
              <h3>Resolved</h3>
              <ul>
                {diff.resolved.map((finding, idx) => (
                  <li key={idx} className="PASS">
                    <strong>{finding.severity}: {finding.message}</strong>
                    <br />
                    {finding.resource} ({finding.rule})
                  </li>
                ))}
              </ul>
            </>
          )}

          {diff.severityChanged.length > 0 && (
            <>
              <h3>Severity changed</h3>
              <ul>
                {diff.severityChanged.map((change, idx) => (
                  <li key={idx}>
                    <strong>{change.beforeSeverity} → {change.afterSeverity}</strong>: {change.resource} ({change.rule})
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      )}

      {history.length === 0 ? (
        <p className="muted">No analyses recorded yet.</p>
      ) : (
        <ul>
          {history.map((item) => (
            <li key={item.id} className={verdictListClass(item.verdict)}>
              <strong>{formatLabel(item.verdict)} ({item.score}) — {item.name}</strong>
              {' '}· team {item.team} · k8s {item.k8s_version} · waived {item.waived_count}
              <br />
              <span className="muted">{item.created_at} by {item.created_by}</span>
              <br />
              <div className="tabs">
                <button type="button" onClick={() => onViewAnalysis(item.id)}>View</button>
                <a className="btn" href={`/api/analyses/${item.id}/export?format=json`}>JSON</a>
                <a className="btn" href={`/api/analyses/${item.id}/export?format=sarif`}>SARIF</a>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
