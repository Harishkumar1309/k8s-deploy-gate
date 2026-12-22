/**
 * Read-only view of recent team-scoped audit log entries.
 */
export function AuditTab({ entries }) {
  return (
    <section>
      <h1>Audit log</h1>
      {entries.length === 0 ? (
        <p className="muted">No audit entries recorded yet.</p>
      ) : (
        <ul>
          {entries.map((entry) => (
            <li key={entry.id}>
              <strong>{entry.action}</strong> by {entry.actor}
              {entry.team ? ` (team ${entry.team})` : ''} — {entry.created_at}
              <br />
              {entry.target_type}
              {entry.target_id ? `/${entry.target_id}` : ''}: {entry.detail}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
