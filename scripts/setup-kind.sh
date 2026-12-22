#!/usr/bin/env sh
set -eu

CLUSTER_NAME="k8s-risk-sim"
CONTEXT="kind-${CLUSTER_NAME}"
CALICO_VERSION="v3.29.3"
CALICO_URL="https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico.yaml"
PROBE_IMAGE="docker.io/library/busybox:1.36.1"
OUT_DIR=".local"
WORKER_KUBECONFIG="${OUT_DIR}/worker.kubeconfig"
TOKEN_DURATION="${SIM_TOKEN_DURATION:-24h}"

if ! kind get clusters | grep -qx "${CLUSTER_NAME}"; then
  echo "Creating disposable kind cluster '${CLUSTER_NAME}'..."
  kind create cluster --config deploy/kind-config.yaml
else
  echo "Disposable kind cluster '${CLUSTER_NAME}' already exists."
fi

echo "Preloading pinned Calico ${CALICO_VERSION} and probe images into kind..."
for IMG in \
  "docker.io/calico/cni:${CALICO_VERSION}" \
  "docker.io/calico/node:${CALICO_VERSION}" \
  "docker.io/calico/kube-controllers:${CALICO_VERSION}" \
  "${PROBE_IMAGE}"; do
  docker pull "${IMG}"
  docker save "${IMG}" | docker exec -i "${CLUSTER_NAME}-control-plane" ctr --namespace=k8s.io images import -
done

echo "Installing pinned Calico ${CALICO_VERSION}..."
kubectl --context "${CONTEXT}" apply -f "${CALICO_URL}"
kubectl --context "${CONTEXT}" -n kube-system rollout status daemonset/calico-node --timeout=240s
kubectl --context "${CONTEXT}" -n kube-system rollout status deployment/calico-kube-controllers --timeout=240s
kubectl --context "${CONTEXT}" wait --for=condition=Ready node --all --timeout=120s

echo "Applying disposable cluster marker and minimal worker RBAC..."
kubectl --context "${CONTEXT}" apply -f deploy/worker-rbac.yaml

SIM_CLUSTER_NAME="${CLUSTER_NAME}" SIM_TOKEN_DURATION="${TOKEN_DURATION}" WORKER_KUBECONFIG_PATH="${WORKER_KUBECONFIG}" ./scripts/rotate-worker-token.sh

echo "Ready. Non-admin worker kubeconfig written to ${WORKER_KUBECONFIG} (token TTL: ${TOKEN_DURATION})."
echo "Start simulation stack with: cp .env.example .env && docker compose --profile simulation up --build -d"
