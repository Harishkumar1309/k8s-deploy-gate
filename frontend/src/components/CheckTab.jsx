import { useState } from 'react'
import { K8S_VERSIONS, apiFetch, formatLabel } from '../api.js'
import { ReportView } from './ReportView.jsx'

/**
 * Primary analysis tab supporting direct YAML paste/upload and sandboxed
 * Helm or Kustomize bundle rendering.
 */
export function CheckTab({
  team,
  k8sVersion,
  onK8sVersionChange,
  report,
  onReportChange,
  onError,
  onSuccess,
}) {
  const [mode, setMode] = useState('yaml')
  const [yaml, setYaml] = useState('')
  const [bundleFiles, setBundleFiles] = useState([])
  const [valuesYaml, setValuesYaml] = useState('')
  const [releaseName, setReleaseName] = useState('release')
  const [namespace, setNamespace] = useState('default')
  const [busy, setBusy] = useState(false)

  async function onYamlFilePicked(event) {
    const file = event.target.files?.[0]
    if (!file) return
    try {
      setYaml(await file.text())
      onReportChange(null)
      onSuccess(`Loaded file "${file.name}".`)
    } catch {
      onError('Could not read the selected file.')
    }
  }

  async function onBundleFilesPicked(event) {
    const picked = Array.from(event.target.files || [])
    try {
      const items = await Promise.all(
        picked.map(async (file) => ({
          path: file.webkitRelativePath || file.name,
          content: await file.text(),
        }))
      )
      setBundleFiles(items)
      onReportChange(null)
      onSuccess(`Selected ${items.length} file(s).`)
    } catch {
      onError('Could not read one or more selected bundle files.')
    }
  }

  async function submitCheck() {
    setBusy(true)
    onError('')
    onSuccess('')
    onReportChange(null)

    try {
      const response = mode === 'yaml'
        ? await apiFetch('/api/analyses', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'web upload', yaml, k8sVersion, team }),
          })
        : await apiFetch('/api/analyses/render', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: `${mode} upload`,
              mode,
              files: bundleFiles,
              valuesYaml: mode === 'helm' ? valuesYaml : null,
              releaseName,
              namespace,
              k8sVersion,
              team,
            }),
          })

      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.message || `Check failed (HTTP ${response.status}).`)
      }
      const data = await response.json()
      onReportChange(data)
      onSuccess(`Analysis complete: ${formatLabel(data.verdict)} (risk score ${data.score}/100).`)
    } catch (err) {
      onError(err.message || 'The check did not run. Confirm the API is up, you have team access, and the input is valid.')
    } finally {
      setBusy(false)
    }
  }

  const canSubmit = !busy && (mode === 'yaml' ? yaml.trim().length > 0 : bundleFiles.length > 0)

  return (
    <section>
      <h1>Check a deployment before it ships</h1>

      <div className="controls">
        <label className="field">
          <span className="field-label">Input mode</span>
          <select
            aria-label="Input mode"
            value={mode}
            onChange={(e) => {
              setMode(e.target.value)
              onReportChange(null)
            }}
          >
            <option value="yaml">YAML</option>
            <option value="helm">Helm chart (sandboxed)</option>
            <option value="kustomize">Kustomize (sandboxed)</option>
          </select>
        </label>

        <label className="field">
          <span className="field-label">Kubernetes version</span>
          <select
            aria-label="Kubernetes version"
            value={k8sVersion}
            onChange={(e) => {
              onK8sVersionChange(e.target.value)
              onReportChange(null)
            }}
          >
            {K8S_VERSIONS.map((version) => (
              <option key={version} value={version}>{version}</option>
            ))}
          </select>
        </label>
      </div>

      {mode === 'yaml' ? (
        <>
          <label className="field" htmlFor="manifest-file-input">
            <span className="field-label">Manifest file (.yaml or .yml)</span>
            <input id="manifest-file-input" type="file" accept=".yaml,.yml" onChange={onYamlFilePicked} />
          </label>
          <label className="field" htmlFor="manifest-yaml-input">
            <span className="field-label">Manifest YAML</span>
            <textarea
              id="manifest-yaml-input"
              aria-label="Manifest YAML"
              value={yaml}
              onChange={(e) => {
                setYaml(e.target.value)
                onReportChange(null)
              }}
            />
          </label>
        </>
      ) : (
        <div className="waiver-form">
          <label className="field" htmlFor="bundle-files-input">
            <span className="field-label">Chart or Kustomize files</span>
            <input id="bundle-files-input" type="file" multiple onChange={onBundleFilesPicked} />
            <span className="muted">
              {bundleFiles.length} file(s) selected (offline sandbox, no network or credentials)
            </span>
          </label>
          {mode === 'helm' && (
            <>
              <label className="field" htmlFor="helm-release-input">
                <span className="field-label">Release name</span>
                <input
                  id="helm-release-input"
                  value={releaseName}
                  onChange={(e) => setReleaseName(e.target.value)}
                />
              </label>
              <label className="field" htmlFor="helm-namespace-input">
                <span className="field-label">Namespace</span>
                <input
                  id="helm-namespace-input"
                  value={namespace}
                  onChange={(e) => setNamespace(e.target.value)}
                />
              </label>
              <label className="field" htmlFor="helm-values-input">
                <span className="field-label">Values YAML (optional)</span>
                <textarea
                  id="helm-values-input"
                  aria-label="values.yaml"
                  value={valuesYaml}
                  onChange={(e) => setValuesYaml(e.target.value)}
                />
              </label>
            </>
          )}
        </div>
      )}

      <button type="button" onClick={submitCheck} disabled={!canSubmit}>
        {busy ? 'Checking…' : 'Check manifest'}
      </button>

      {report && <ReportView report={report} />}
    </section>
  )
}
