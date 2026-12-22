#!/usr/bin/env sh
# Rotates the short-lived non-admin ServiceAccount token in .local/worker.kubeconfig
# without recreating the disposable kind cluster or reinstalling Calico.
set -eu

CLUSTER_NAME="${SIM_CLUSTER_NAME:-k8s-risk-sim}"
CONTEXT="kind-${CLUSTER_NAME}"
OUT_DIR=".local"
WORKER_KUBECONFIG="${WORKER_KUBECONFIG_PATH:-${OUT_DIR}/worker.kubeconfig}"
TOKEN_DURATION="${SIM_TOKEN_DURATION:-24h}"

if ! kubectl --context "${CONTEXT}" get serviceaccount k8s-risk-worker -n k8s-risk-system >/dev/null 2>&1; then
  echo "ERROR: k8s-risk-worker ServiceAccount not found in context '${CONTEXT}'. Run ./scripts/setup-kind.sh first." >&2
  exit 1
fi

mkdir -p "$(dirname "${WORKER_KUBECONFIG}")"
TMP_FILE="$(mktemp "${WORKER_KUBECONFIG}.XXXXXX")"
trap 'rm -f "${TMP_FILE}"' EXIT

CA_DATA="$(kubectl --context "${CONTEXT}" config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')"
TOKEN="$(kubectl --context "${CONTEXT}" create token k8s-risk-worker -n k8s-risk-system --duration="${TOKEN_DURATION}")"

umask 077
cat > "${TMP_FILE}" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: ${CLUSTER_NAME}
    cluster:
      server: https://${CLUSTER_NAME}-control-plane:6443
      certificate-authority-data: ${CA_DATA}
contexts:
  - name: ${CONTEXT}
    context:
      cluster: ${CLUSTER_NAME}
      user: k8s-risk-worker
current-context: ${CONTEXT}
users:
  - name: k8s-risk-worker
    user:
      token: ${TOKEN}
EOF
# Readable by the non-root worker container (UID 10001) via read-only bind mount.
chmod 0644 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${WORKER_KUBECONFIG}"

echo "Rotated worker token in ${WORKER_KUBECONFIG} (TTL: ${TOKEN_DURATION})."
