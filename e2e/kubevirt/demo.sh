#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Start a standalone OpenShell gateway on the host whose Kubernetes compute
# driver runs in `runtime = "kubevirt"` mode against a local k3d cluster
# (see e2e/kubevirt/README.md for the walkthrough).
#
# This is a manual acceptance lane: nothing in CI schedules it. Mirrors
# tasks/scripts/gateway-vm.sh (the libkrun VM driver dev gateway) but
# provisions KubeVirt VirtualMachines instead. The gateway runs on the host
# with the k3d kubeconfig; sandbox guests reach it over the k3d docker bridge
# (http://<bridge-gateway>:<port>).
#
# Prerequisites (see README.md):
#   - a k3d cluster with KubeVirt deployed and the guest image imported
#   - e2e/kubevirt/build-guest-image.sh has been run
#
# Usage: e2e/kubevirt/demo.sh [--demo]
#   --demo    after the gateway starts, run the create/exec/teardown demo
#             (requires the gateway to stay in the foreground; the demo runs
#             against it from a background shell)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PORT="${OPENSHELL_SERVER_PORT:-18085}"
GATEWAY_NAME="kubevirt"
STATE_DIR="${ROOT}/.cache/gateway-kubevirt"
LOG_LEVEL="${OPENSHELL_LOG_LEVEL:-info}"
CARGO_TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"
GATEWAY_BIN="${CARGO_TARGET}/release/openshell-gateway"
OPENSHELL_CLI="${CARGO_TARGET}/release/openshell"
SANDBOX_NAMESPACE="kubevirt-sandboxes"
GUEST_IMAGE="${OPENSHELL_KUBEVIRT_GUEST_IMAGE:-openshell/sandbox-vm:dev}"
# The guest profile: unset keeps the driver default (capability-free), so a
# plain run renders the same config it always has. "outside-only" runs the
# workload as real guest root; the supervisor then treats the guest as
# untrusted and refuses every policy section it cannot enforce.
GUEST_MODE="${OPENSHELL_KUBEVIRT_GUEST_MODE:-}"

RUN_DEMO=0
case "${1:-}" in
    --demo) RUN_DEMO=1 ;;
    "") ;;
    *)
        echo "usage: $0 [--demo]" >&2
        exit 2
        ;;
esac
# One supervisor per sandbox: the config validation rejects the
# gateway-shared supervisor for the kubevirt runtime, so every sandbox here
# runs on its own supervisor Pod.

# The k3d docker bridge gateway is the host address guests use to reach the
# gateway (k3d prints it at cluster creation; derive it from the network).
CLUSTER="${OPENSHELL_KUBEVIRT_CLUSTER:-openshell-kubevirt}"
# The bridge gateway is the host address guests use to reach the gateway.
# Docker and podman report it with different JSON shapes; try both.
BRIDGE_IP="$(docker network inspect "k3d-${CLUSTER}" \
    -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)"
if [ -z "${BRIDGE_IP}" ]; then
    BRIDGE_IP="$(podman network inspect "k3d-${CLUSTER}" \
        -f '{{(index .Subnets 0).Gateway}}' 2>/dev/null || true)"
fi
[ -n "${BRIDGE_IP}" ] || { echo "could not resolve the k3d-${CLUSTER} bridge gateway IP" >&2; exit 1; }
GRPC_ENDPOINT="https://${BRIDGE_IP}:${PORT}"

echo "==> Building openshell-gateway and openshell CLI"
cargo build --release -p openshell-gateway -p openshell-cli

TLS_DIR="${STATE_DIR}/tls"
SUPERVISOR_CA_SECRET="${OPENSHELL_KUBEVIRT_SUPERVISOR_CA_SECRET:-openshell-server-tls}"
PKI_DIR="${STATE_DIR}/tls/pki"
if [ ! -f "${PKI_DIR}/server/tls.crt" ]; then
    mkdir -p "${PKI_DIR}"
    "${GATEWAY_BIN}" generate-certs --output-dir "${PKI_DIR}" \
        --server-san 127.0.0.1 --server-san "${BRIDGE_IP}" \
        --server-san localhost --server-san "${GATEWAY_NAME}" \
        >/dev/null
fi
# The dedicated supervisor Pods live in the sandbox namespace and
# verify the gateway through this CA (client_tls_secret_name).
kubectl create namespace "${SANDBOX_NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n "${SANDBOX_NAMESPACE}" create secret generic "${SUPERVISOR_CA_SECRET}" \
    --from-file=ca.crt="${PKI_DIR}/ca.crt" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
if [ ! -f "${TLS_DIR}/jwt/signing.pem" ]; then
    echo "==> Generating local gateway credentials"
    "${GATEWAY_BIN}" generate-certs --output-dir "${TLS_DIR}"
fi

mkdir -p "${STATE_DIR}"
# The demo is single-shot: drop any sandbox records left by a previous run
# so `sandbox create --name kubevirt-demo` is reproducible. Nothing durable is
# kept in this gateway.
rm -f "${STATE_DIR}"/gateway.db*
# The dedicated topology (the only one the KubeVirt runtime accepts) runs one
# supervisor Pod per sandbox with the locally imported supervisor image and
# the gateway-CA client-TLS Secret synced into the sandbox namespace above.
DEDICATED_KEYS=$(cat <<FRAG
supervisor_image = "${OPENSHELL_KUBEVIRT_SUPERVISOR_IMAGE:-openshell/supervisor:dev}"
client_tls_secret_name = "${SUPERVISOR_CA_SECRET}"
FRAG
)

GUEST_MODE_KEY=""
if [ -n "${GUEST_MODE}" ]; then
    GUEST_MODE_KEY="guest_mode = \"${GUEST_MODE}\""
fi

CONFIG_PATH="${STATE_DIR}/gateway.toml"
cat >"${CONFIG_PATH}" <<EOF
# OpenShell gateway for the KubeVirt runtime mode (e2e/kubevirt/).
[openshell]
version = 2

[openshell.gateway]
# Driver selection moved to the OPENSHELL_DRIVERS environment variable on
# current main (a single `compute_driver` file key also exists).
# TLS is required: the dedicated supervisor Pod's assignment token travels
# only over TLS. 0.0.0.0: the supervisor Pods and the CLI reach the gateway
# through the k3d docker bridge (https://172.18.0.1:PORT) and 127.0.0.1.
bind_address = "0.0.0.0:${PORT}"
health_bind_address = "127.0.0.1:$((PORT + 1))"

[openshell.gateway.auth]
allow_unauthenticated_users = true

[openshell.gateway.tls]
cert_path = "${PKI_DIR}/server/tls.crt"
key_path = "${PKI_DIR}/server/tls.key"
client_ca_path = "${PKI_DIR}/ca.crt"

[openshell.gateway.gateway_jwt]
signing_key_path = "${TLS_DIR}/jwt/signing.pem"
public_key_path = "${TLS_DIR}/jwt/public.pem"
kid_path = "${TLS_DIR}/jwt/kid"
gateway_id = "kubevirt"
ttl_secs = 3600

[openshell.drivers.kubernetes]
runtime = "kubevirt"
gateway_id = "kubevirt"
namespace = "${SANDBOX_NAMESPACE}"
grpc_endpoint = "${GRPC_ENDPOINT}"
${DEDICATED_KEYS}

[openshell.drivers.kubernetes.kubevirt]
guest_image = "${GUEST_IMAGE}"
guest_image_pull_policy = "IfNotPresent"
cpu_cores = 1
memory = "1Gi"
${GUEST_MODE_KEY}
EOF

# Register the gateway for the CLI (mTLS: the supervisor Pods require
# gateway TLS, so the demo generates a PKI bundle into the state directory
# and lays the client side into the CLI's gateway directory). The demo runs
# the CLI against an isolated XDG_CONFIG_HOME under the demo state
# directory, so the user's own ~/.config/openshell is never touched.
CONFIG_HOME="${STATE_DIR}/cli-config"
export XDG_CONFIG_HOME="${CONFIG_HOME}"
GATEWAY_DIR="${CONFIG_HOME}/openshell/gateways/${GATEWAY_NAME}"
rm -rf "${GATEWAY_DIR}"
mkdir -p "${GATEWAY_DIR}"
mkdir -p "${GATEWAY_DIR}/mtls"
cp "${PKI_DIR}/ca.crt" "${GATEWAY_DIR}/mtls/ca.crt"
cp "${PKI_DIR}/client/tls.crt" "${GATEWAY_DIR}/mtls/tls.crt"
cp "${PKI_DIR}/client/tls.key" "${GATEWAY_DIR}/mtls/tls.key"
chmod 0600 "${GATEWAY_DIR}/mtls/tls.key"
cat >"${GATEWAY_DIR}/metadata.json" <<EOF
{
  "name": "${GATEWAY_NAME}",
  "gateway_endpoint": "https://127.0.0.1:${PORT}",
  "is_remote": false,
  "gateway_port": ${PORT},
  "auth_mode": "mtls"
}
EOF
printf '%s' "${GATEWAY_NAME}" >"${CONFIG_HOME}/openshell/active_gateway"

# Sandboxes render into a dedicated namespace.
kubectl create namespace "${SANDBOX_NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

cleanup() {
    if [ "${RUN_DEMO}" = "1" ] && [ -n "${GATEWAY_PID:-}" ]; then
        kill "${GATEWAY_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo
echo "Starting KubeVirt-mode Kubernetes gateway..."
echo "  gateway:    ${GATEWAY_NAME} (http://127.0.0.1:${PORT})"
echo "  guest view: ${GRPC_ENDPOINT}"
echo "  namespace:  ${SANDBOX_NAMESPACE}"
echo "  guest disk: ${GUEST_IMAGE}"
echo

# The gateway may run on a restricted kubeconfig (e.g. one minted from the
# chart's gateway ServiceAccount, to prove the Helm RBAC is sufficient):
# set OPENSHELL_KUBEVIRT_GATEWAY_KUBECONFIG. The demo's own kubectl calls keep
# the ambient KUBECONFIG (they are demo scaffolding: namespace and CA
# Secret setup).
KUBECONFIG="${OPENSHELL_KUBEVIRT_GATEWAY_KUBECONFIG:-${KUBECONFIG}}" \
    OPENSHELL_DRIVERS=kubernetes "${GATEWAY_BIN}" \
    --config "${CONFIG_PATH}" \
    --port "${PORT}" \
    --log-level "${LOG_LEVEL}" \
    --db-url "sqlite:${STATE_DIR}/gateway.db?mode=rwc" &
GATEWAY_PID=$!

# Wait for the gateway to accept requests.
for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:$((PORT + 1))/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

if [ "${RUN_DEMO}" = "1" ]; then
    "${ROOT}/e2e/kubevirt/run-demo.sh" || {
        kill "${GATEWAY_PID}" 2>/dev/null || true
        exit 1
    }
    kill "${GATEWAY_PID}" 2>/dev/null || true
    trap - EXIT
    wait "${GATEWAY_PID}" 2>/dev/null || true
else
    wait "${GATEWAY_PID}"
fi
