/**
 * Custom 404 view shown for unrecognized client-side routes.
 */
export function NotFoundPage({ onGoHome }) {
  return (
    <section className="not-found" aria-labelledby="not-found-title">
      <p className="not-found-code" aria-hidden="true">404</p>
      <h2 id="not-found-title">Page not found</h2>
      <p className="muted">
        The address you opened does not match any view in Deployment Risk Check.
      </p>
      <a
        className="btn"
        href="/"
        onClick={(event) => {
          event.preventDefault()
          onGoHome()
        }}
      >
        Back to Check
      </a>
    </section>
  )
}
