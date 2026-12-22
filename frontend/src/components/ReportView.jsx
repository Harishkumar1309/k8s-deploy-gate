import { formatLabel } from '../api.js'

/**
 * Renders the verdict summary, check statuses, active findings, and waived findings
 * for a single analysis report.
 */
export function ReportView({ report }) {
  return (
    <section>
      <h2 className={report.verdict}>
        {formatLabel(report.verdict)}, risk score {report.score} of 100 (Kubernetes {report.k8sVersion}, team {report.team})
      </h2>

      <div className="controls">
        <span className="muted">{report.name} — {report.id}</span>
        <div className="tabs">
          <a className="btn" href={`/api/analyses/${report.id}/export?format=json`}>Export JSON</a>
          <a className="btn" href={`/api/analyses/${report.id}/export?format=sarif`}>Export SARIF</a>
        </div>
      </div>

      {report.checks?.length > 0 && (
        <ul className="checks">
          {report.checks.map((check, idx) => (
            <li key={idx} className={check.status}>
              <strong>{check.name}: {formatLabel(check.status)}</strong> — {check.detail}
            </li>
          ))}
        </ul>
      )}

      <ul>
        {report.findings.map((finding, idx) => (
          <li key={idx} className={finding.severity}>
            <strong>{formatLabel(finding.severity)}: {finding.message}</strong>
            <br />
            {finding.resource} ({finding.rule})
          </li>
        ))}
      </ul>

      {report.waivedFindings?.length > 0 && (
        <>
          <h3>Waived findings ({report.waivedFindings.length})</h3>
          <ul>
            {report.waivedFindings.map((waived, idx) => (
              <li key={idx} className="NOT_EVALUATED">
                <strong>Waived ({waived.severity}): {waived.message}</strong>
                <br />
                {waived.resource} ({waived.rule}) — owner: {waived.owner}, reason: {waived.reason}, expires: {waived.expiresAt}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  )
}
