# KubeVirt runtime mode (manual acceptance lane)

This directory holds the manual acceptance lane for running OpenShell
sandboxes as **KubeVirt VirtualMachines** through the Kubernetes compute
driver, instead of `agents.x-k8s.io` Sandbox CRs reconciled into pods.

**Nothing schedules this lane.** It is not wired into `e2e/rust`, `e2e/run.sh`,
`tasks/`, or any workflow: it needs a cluster with nested KVM, a KubeVirt
install, and a purpose-built guest image, so it is run by hand when the driver
changes. Run `e2e/kubevirt/demo.sh --demo` and read the result.

The guest boots OpenShell's **capability-free boundary**: the driver renders
the pod path's boundary artifacts into a cloud-init payload, the guest init
stages them on a tmpfs, and `openshell-sandbox launch-capability-free` drops
to the guest image's unprivileged account before running the workload. In-guest
enforcement (capability drop, `no_new_privs`, Landlock, seccomp) is the same as
in a container sandbox, and it sits behind the per-sandbox Kubernetes egress
fence and the supervisor's policy evaluation.

The runtime supports one supervisor topology: **a dedicated supervisor Pod per
sandbox**. `supervisor_topology = "gateway"` is rejected for this runtime.

## What the lane proves

1. `openshell sandbox create` reaches **Ready**: the driver creates the
   `VirtualMachine` (Halted first, so its UID is captured for the claims), the
   supervisor generation (a dedicated supervisor Pod with its per-sandbox
   Service and bootstrap Secret), the egress-fence NetworkPolicy, the bootstrap
   Secret, and the workspace PVC; the guest boots, its boundary dials the
   supervisor over the runtime connection, and the supervisor session
   establishes.
2. **Exec in the VM** as the unprivileged workload; the environment carries no
   gateway material (no token, no endpoint).
3. **L4/L7 network policy** enforced by the supervisor: allowed and denied
   raw-TCP connects, and HTTPS GET allowed / POST denied through the L7 proxy.
   The GET also proves the per-sandbox proxy CA reaches the guest.
4. **Egress fencing**: the virt-launcher pod's NetworkPolicy admits only that
   sandbox's supervisor — there is no DNS allowance, so direct DNS to the
   kube-dns Service or the CoreDNS pods is blocked; the guest's resolver is the
   boundary's loopback relay (`127.0.0.53`), which answers policy-approved
   names synthetically and never sends a non-policy name upstream. The workload
   holds no effective capabilities, so it cannot reconfigure in-guest
   networking, and a direct connect to a raw address is refused.
5. **Stop/start**: `Halted`/`Once` run-strategy mapping with the VM UID and
   fence UID stable across generations; start re-renders the boundary bootstrap
   for the new generation and provisions a fresh supervisor Pod whose new UID
   the re-rendered bootstrap claims.
6. **Fence verification** on every start: the expected fence (UID + rendered
   spec) is persisted on the VM; a spec edit fails start with a drift
   Precondition, a label-only edit is accepted. A 30-second reconciler
   re-renders and restores a drifted, replaced, or deleted fence.
7. A guest whose runtime exits powers off (no kernel panic, no hung QEMU): the
   VMI completes, the driver maps it to the terminal `VMFailed` condition, and
   a main-process exit surfaces `Error` with the exit code.
8. `sandbox delete` removes the VM, its companions, and the fence with zero
   leftovers.

## How it works

```
┌──────────────┐   kube-rs (kubeconfig)    ┌─────────────────────────┐
│ openshell-   │◀═══ assignment stream ═══▶│ k3d cluster (local)     │
│ gateway      │   (TLS, supervisor token) │                         │
│ (host, TLS)  │                           │ kubevirt.io/v1          │
│              │   kube-rs                 │  VirtualMachine         │
└──────┬───────┘──────────────────────────▶└─▶ VMI ─▶ virt-launcher
       │                                     pod ─▶ QEMU/KVM guest
       │ routed runtime connection (TLS)            (Alpine + openshell-
       │         ┌──────────────────────┐            sandbox boundary)
       ╚════════▶│ supervisor Pod       │   ▲
                 │ (dedicated: per-     │   │ fence NetworkPolicy:
                 │  sandbox Pod+Service │   │  launcher egress → only
                 │  in the sandbox      │   │  this sandbox's supervisor
                 │  namespace)          │   │
                 └──────────────────────┘   │
                                            │
              VM volumes:                   │
               rootdisk     containerDisk (boot ext4 + kernel/initrd)
               cloudinit    bootstrap Secret (cloudInitNoCloud ISO)
               workspace    PVC (virtio-fs, mounted at /sandbox)
```

- **Driver** (`crates/openshell-driver-kubernetes`): a `runtime = "kubevirt"`
  mode in `[openshell.drivers.kubernetes]` that provisions one dedicated
  supervisor Pod per sandbox (reusing the pod path's `supervisor_pod`,
  `boundary_service`, `supervisor_bootstrap_secret`, and control-policy
  renderers with `VirtualMachine` owner references). It creates
  `VirtualMachine` objects directly — the KubeVirt controller replaces the
  Agent Sandbox controller — and maps get/list/watch/stop/start/delete onto
  VM/VMI state. See `src/kubevirt.rs`, `src/kubevirt_boundary.rs`, and the
  `KubeVirt` branches in `src/driver.rs`.
- **Boundary delivery**: the driver renders the pod path's boundary artifacts
  (`boundary.json` + session TLS, from the shared `render_boundary_bootstrap`
  helper) into a shell-sourceable cloud-init `userData` (base64 lines, no
  gateway material). The guest init stages them on a tmpfs and runs
  `openshell-sandbox launch-capability-free 10001 10001 <config>`; the boundary
  dials the per-sandbox `os-supervisor-<id>` Service of its dedicated
  generation.
- **Guest image** (`build-guest-image.sh`): Alpine + static-musl
  `openshell-sandbox` binary + the init script + a virt kernel, booted via
  direct kernel boot. The guest's resolver is the boundary's loopback DNS relay
  (`127.0.0.53`).
- **Readiness** stays gateway-owned: the driver reports VM/VMI conditions only;
  the sandbox becomes `Ready` when the supervisor session connects.

## Files

| File | Purpose |
|---|---|
| `build-guest-image.sh` | Builds the `openshell/sandbox-vm:dev` containerDisk (Alpine rootfs + static musl `openshell-sandbox` + guest init + kernel, repacked initramfs, KubeVirt's `container-disk` helper). |
| `guest-init.sh` | Guest PID-1 init (baked into the image): network setup, bootstrap staging, workspace mount, then the boundary as a child in the payload's guest mode, and poweroff when it exits. |
| `initramfs-init.sh` | Boot-stage initramfs init: mounts the read-only containerDisk root, stacks the writable tmpfs overlay, bind-pins the guest init + boundary binary from the image, and switch_roots. |
| `idmap-mount.c` | Static-musl helper that idmaps the virtiofs workspace mount to the workload uid/gid, because virtiofsd runs as the launcher's fsGroup and cannot act as an arbitrary guest uid. Required for `/sandbox` to be writable by an unprivileged workload; a root workload is not idmapped, since virtiofsd already performs its requests as the fsGroup. |
| `demo.sh` | Starts a host gateway (TLS) against the local cluster and registers it as the CLI's mTLS gateway; `--demo` then runs `run-demo.sh` against it. Without `--demo` it holds the gateway in the foreground for hand-driven CLI runs. |
| `run-demo.sh` | The full acceptance run (10 steps, no failure tolerance): create → Ready, fence check, exec, env scrub, L4/L7 policy, direct-egress block, stop/start with stable VM/fence UIDs (a rotated and re-claimed supervisor Pod UID), fence drift verification, main-process exit → Error, delete with zero leftovers. |
| `demo-policy.yaml` | The acceptance policy: one raw-TCP allowance, L4 denial, and L7 HTTPS GET-allow/POST-deny. |

## Reproducing

Prerequisites: a Linux host with KVM (`/dev/kvm`), docker, k3d, kubectl,
helm, and this repo built (`cargo build --release -p openshell-gateway -p
openshell-cli`; the guest image build compiles the boundary itself as static
musl).

E2e prerequisites (discovered the hard way):

- `OPENSHELL_BIN=$CARGO_TARGET_DIR/debug/openshell` — the sandbox_lifecycle
  tests spawn the CLI via this env var (default is `target/debug/openshell`
  relative to the repo, which misses when `CARGO_TARGET_DIR` is redirected)
- `util-linux-script` installed — the TTY tests run the CLI under a PTY via
  `/usr/bin/script`; on minimal Fedora installs this is a separate subpackage
- `docker pull public.ecr.aws/docker/library/python:3.13-slim` — the
  `driver_config_volume` suite builds an OCI test image from this base

```shell
# 1. Cluster: k3d with /dev/kvm passed to the node and working DNS.
#    (KubeVirt >= 1.9's containerDisk flow needs the Kubernetes ImageVolume
#    feature, so use k8s >= 1.33 — k3s v1.35.x is known good. The static
#    resolv.conf works around docker handing the k3d node an unreachable
#    stub resolver on hosts that run systemd-resolved.)
printf 'nameserver 10.43.0.10\nnameserver 1.1.1.1\noptions ndots:0\n' > /tmp/kubevirt-e2e-resolv.conf
K3D_FIX_DNS=false k3d cluster create openshell-kubevirt \
  --image rancher/k3s:v1.35.9-k3s1 \
  --volume /dev/kvm:/dev/kvm@server:0 \
  --volume /tmp/kubevirt-e2e-resolv.conf:/etc/resolv.conf@server:0 \
  --k3s-arg "--disable=traefik@server:0"

# If virt-handler crash-loops with "Failed to create an inotify watcher:
# too many open files", raise the host limit:
#   sudo sysctl -w fs.inotify.max_user_instances=1024

# 2. KubeVirt (v1.9.1 known good) with virtio-fs PVC sharing enabled.
kubectl apply -f https://github.com/kubevirt/kubevirt/releases/download/v1.9.1/kubevirt-operator.yaml
kubectl apply -f https://github.com/kubevirt/kubevirt/releases/download/v1.9.1/kubevirt-cr.yaml
kubectl patch kubevirt kubevirt -n kubevirt --type merge \
  -p '{"spec":{"configuration":{"developerConfiguration":{"featureGates":["EnableVirtioFsStorageVolumes"]}}}}'
kubectl wait --for=condition=Available deployment/virt-api -n kubevirt --timeout=600s

# 3. Guest image, then the supervisor image (both from this branch).
e2e/kubevirt/build-guest-image.sh
k3d image import openshell/sandbox-vm:dev -c openshell-kubevirt
mise run build:docker:supervisor   # builds openshell/supervisor:dev (podman)
# import it into the cluster's docker+k3d (docker load from a podman save):
podman save openshell/supervisor:dev -o /tmp/supervisor.tar
docker load -i /tmp/supervisor.tar
k3d image import openshell/supervisor:dev -c openshell-kubevirt

# 4. Run the demo (builds the gateway + CLI, starts the gateway, runs the
#    full acceptance, tears the sandbox down). One supervisor Pod per
#    sandbox, created by the driver from the locally imported
#    openshell/supervisor:dev image; no cluster-side supervisor is needed.
e2e/kubevirt/demo.sh --demo

# 5. (Optional) prove the chart's RBAC is sufficient: render the chart's
#    ServiceAccount and Roles for the kubevirt runtime, mint a kubeconfig
#    from the gateway ServiceAccount token, and run the gateway on it
#    (the demo's own kubectl scaffolding keeps the ambient KUBECONFIG).
# The serviceaccount template renders the gateway SA first (namespace-less)
# and then the sandbox SA (pinned to the sandbox namespace, which -n
# openshell would reject — the demos do not need it): take the first
# document only.
helm template openshell deploy/helm/openshell -n openshell \
    --set agentSandbox.preflight.enabled=false \
    --set gatewayConfig."openshell\.drivers\.kubernetes"."runtime"=kubevirt \
    --set server.sandboxNamespace=kubevirt-sandboxes \
    -s templates/serviceaccount.yaml \
    | sed -n '1,/^---$/p' \
    | kubectl apply -n openshell -f -
helm template openshell deploy/helm/openshell -n openshell \
    --set agentSandbox.preflight.enabled=false \
    --set gatewayConfig."openshell\.drivers\.kubernetes"."runtime"=kubevirt \
    --set server.sandboxNamespace=kubevirt-sandboxes \
    -s templates/role.yaml -s templates/rolebinding.yaml \
    -s templates/clusterrole.yaml -s templates/clusterrolebinding.yaml \
    -s templates/peer-role.yaml \
    | kubectl apply -f -
SA=openshell-openshell  # match the chart's gateway ServiceAccount name (release-openshell)
TOKEN="$(kubectl create token "${SA}" -n openshell --duration=2h)"
SERVER="$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.server}')"
CA="$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')"
cat > /tmp/openshell-sa-kubeconfig <<EOF
apiVersion: v1
kind: Config
clusters: [{name: openshell-kubevirt, cluster: {server: ${SERVER}, certificate-authority-data: ${CA}}}]
contexts: [{name: openshell-kubevirt, context: {cluster: openshell-kubevirt, user: ${SA}}}]
current-context: openshell-kubevirt
users: [{name: ${SA}, user: {token: ${TOKEN}}}]
EOF
OPENSHELL_KUBEVIRT_GATEWAY_KUBECONFIG=/tmp/openshell-sa-kubeconfig \
    e2e/kubevirt/demo.sh --demo
```

The demo gateway's PKI lives in `.cache/gateway-kubevirt/tls/pki/`; deleting it
(or running from a fresh checkout) mints a new CA, which `demo.sh` syncs into
the sandbox namespace's `openshell-server-tls` Secret used by the dedicated
supervisor Pods (`client_tls_secret_name`).

Output of one clean `run-demo.sh` run on KubeVirt v1.9.1 / k3d (k3s
v1.35.9), gateway logs elided. Every step fails the run on error — there is no
Ready-wait tolerance.

```
=== 1/10 create reaching Ready (boundary dials the dedicated supervisor) ===
Created sandbox: kubevirt-demo
virtualmachine.kubevirt.io/default--kubevirt-demo                            Running   True
virtualmachineinstance.kubevirt.io/default--kubevirt-demo                    Running   True
secret/default--kubevirt-demo-boot-<generation>                              Opaque    1
persistentvolumeclaim/default--kubevirt-demo-workspace                       Bound     2Gi
pod/os-supervisor-<id>                                                       1/1       Running
supervisor Pod UID matches the kubevirt.supervisor_pod_uid claim
=== 2/10 fence NetworkPolicy and its podSelector ===
exactly one virt-launcher pod matches the fence podSelector
fence egress selects exactly this sandbox's supervisor Pod
=== 3/10 exec inside the VM ===
Linux (none) 6.12.119-0-virt #1-Alpine SMP PREEMPT_DYNAMIC x86_64 Linux
uid=10001(sandbox) gid=10001(sandbox)
init
workload runs as uid 10001 (capability-free boundary)
workspace writable by the workload (idmapped virtiofs)
=== 4/10 no gateway material in the workload environment ===
environment clean (no BOUNDARY/PRIVATE/TOKEN/OPENSHELL_ENDPOINT vars)
=== 5/10 L4 allow/deny and L7 HTTPS GET allow / POST deny ===
L4 ALLOW: connected
L4 DENY: connect to example.org:80 blocked (OCSF DENIED confirmed)
L7 GET over HTTPS allowed (per-sandbox proxy CA trusted in the guest)
L7 POST denied (HTTP 403)
=== 6/10 direct egress from the guest is blocked ===
workload holds no effective capabilities (capability-free boundary)
direct egress and raw DNS blocked (fail-closed)
fence check: launcher pod -> 1.1.1.1:443 refused (Connection refused)
fence check: launcher pod -> supervisor 10.43.188.104:5500 reachable (selective)
=== 7/10 stop -> start -> Ready with VM and fence UIDs unchanged ===
supervisor Pod deleted by stop
VM uid unchanged; fence uid unchanged
workspace data survived stop/start and stays writable
supervisor Pod UID rotated and re-claimed
one current-generation instance Secret (previous generation pruned)
=== 8/10 fence verification: spec drift fails start, label-only edit passes ===
spec drift rejected: spec drifted from the rendered shape (podSelector, policyTypes, or egress
M1 reconciler re-fenced the drifted fence (spec restored)
label-only fence edit accepted (resourceVersion moved, spec unchanged)
=== 9/10 main-process exit -> Error ===
  Last exit code: 137
main process exit observed through the boundary session (Error, exit code 137)
=== 10/10 delete -> zero leftover managed objects ===
supervisor Pod gone after delete
zero leftover vm/vmi/pod/svc/secret/pvc/netpol for sandbox <id>
demo complete (dedicated supervisor topology, capability-free guest):
Ready, exec as the unprivileged workload, clean environment, L4/L7
policy through the supervisor, bypass blocked, stop/start, fence
verification, dead-runtime Error, and clean teardown all verified
```

Stop semantics: stop waits for the VM's ready flag to clear; the VMI and
virt-launcher pod can take another ~30 seconds to terminate, during which the
fence (owner-referenced to the VM) still applies.

Boundary-port ingress: the control-ingress policy (`os-control-<id>`) selects
only the pair's supervisor Pod, so no pod — forged labels or not — can reach
the virt-launcher on the boundary port; the fence's deny-all ingress is the
whole story for the launcher. Residual, inherent to `NetworkPolicy` label
selection: a pod that forges the pair's workload labels can still reach the
supervisor's boundary port at the network level. The actual boundary is the
supervisor's pinned TLS plus the descriptor/claims check (a forged pod cannot
authenticate), and namespace RBAC — the gateway's `ServiceAccount` should be
the only identity allowed to create pods in the sandbox namespace (the chart's
RBAC delivers the gateway side; step 5 proves it).

Start semantics: the plan is decided from the run strategy, the VM status, and
the paired VMI's phase. A halted VM boots with a single `Once` patch
(`PatchOnce`). A live or booting VMI makes start idempotent (`AlreadyRunning`).
A terminal VMI under `Once` is bounced through `Halted` first. The create holds
the VM `Halted` while it captures the UID and builds the companions (fence,
Secret, instance registration) — during that window the VM carries the
`openshell.ai/kubevirt-create-in-flight` annotation so the watch reports
`Bootstrapping` (Provisioning) rather than `Suspended` (Stopped, which would
withdraw the just-registered instance).

### The two guest modes

`kubevirt.guest_mode` picks who the workload is; the guest image is the same in
both modes, because the driver carries the mode in the bootstrap payload's
`OPENSHELL_WORKLOAD_MODE` and `guest-init.sh` branches on it.

| | `capability-free` (default) | `outside-only` |
|---|---|---|
| Workload | the image's `sandbox` account, 10001:10001 | real guest uid 0, all capabilities |
| Boundary launch | `launch-capability-free <uid> <gid> <config>` | `launch-privileged <config>` |
| In-guest enforcement | capability drop, `no_new_privs`, Landlock, child seccomp, mediated network broker | none — skipped rather than faked |
| Supervisor trust class | trusted boundary | untrusted guest |
| Policies that hold | network by the supervisor, filesystem by Landlock, binary and process rules by the seccomp broker | network only, while traffic goes through the relay |
| `/sandbox` | idmapped to 10001 | shared as-is: virtiofsd performs guest root's requests as the launcher's fsGroup |

An outside-only guest is refused rather than silently weakened: the supervisor
skips image policy discovery, refuses provider files and environment, builds
the policy engine with `require_binary_identity` off, and rejects any policy
that authors filesystem, landlock, process identity, per-binary, or Cedar
sections. `demo-policy-outside-only.yaml` is the matching network-only policy;
`demo-policy.yaml`'s `binaries` lists are meaningless for a root workload and
are rejected.

To run the lane against the root mode, set the driver config with
`OPENSHELL_KUBEVIRT_GUEST_MODE=outside-only`, which `demo.sh` renders into the
gateway config it writes (`guest_mode` is unset — the driver default — when the
variable is empty):

```shell
OPENSHELL_KUBEVIRT_GUEST_MODE=outside-only e2e/kubevirt/demo.sh   # then drive the CLI
```

```shell
# create, exec as uid 0, prove the root overlay and the fence
openshell sandbox create --detach --name kvroot --policy e2e/kubevirt/demo-policy-outside-only.yaml
openshell sandbox exec kvroot -- id
openshell sandbox exec kvroot -- sh -c 'echo written-by-root > /sandbox/probe && cat /sandbox/probe'
openshell sandbox exec kvroot -- sh -c 'apk add --no-cache tree && tree /sandbox'   # needs real root
openshell sandbox exec kvroot -- sh -c 'nc -w3 1.1.1.1 443; echo "direct egress rc=$?"'
openshell sandbox stop kvroot && openshell sandbox start kvroot
openshell sandbox exec kvroot -- ls /usr/bin/tree || echo "root overlay wiped by stop/start"
openshell sandbox delete kvroot
```

What a denied egress looks like: the relay accepts the connection before the
supervisor decides, so a denied TCP connect completes its handshake and is
then reset. The authoritative record is the supervisor's OCSF denial, not the
client's error.

`run-probes.sh` is the adversarial lane for this mode: it records what a root
guest can do to its own VM (reset, iTCO watchdog, a lying guest agent,
virtiofsd's operation surface, launcher-netns listeners). It is an artifact,
not a check — nothing schedules it.

### The demo policy and the busybox binary-identity gotcha

`demo-policy.yaml` names `/usr/bin/busybox` in its `binaries` lists, not
`/usr/bin/nc` or `/usr/bin/wget`. The supervisor matches the kernel-resolved
executable path, and every busybox applet resolves to `/usr/bin/busybox`, so a
binary-scoped rule must name busybox — which then grants every applet the
filesystem policy allows to run. A policy with no `binaries` list allows no
binary-scoped network access at all, because `require_binary_identity` is on
for this guest.

Run `e2e/kubevirt/demo.sh` (without `--demo`) to keep the gateway in the
foreground and drive the CLI by hand; it registers gateway `kubevirt`
(`https://127.0.0.1:18085`, mTLS) as the CLI's active gateway.

### Inspecting a running sandbox

```shell
kubectl get vm,vmi,pod,secret,pvc -n kubevirt-sandboxes
# serial console (guest boot + boundary logs):
kubectl exec -n kubevirt-sandboxes $(kubectl get pod -l kubevirt.io=virt-launcher \
  -n kubevirt-sandboxes -o jsonpath='{.items[0].metadata.name}') -c compute -- \
  cat /var/run/kubevirt-private/$(kubectl get vmi default--kubevirt-demo \
  -n kubevirt-sandboxes -o jsonpath='{.metadata.uid}')/virt-serial0-log | tail -30
```

## Teardown

```shell
# remove sandbox resources (if any)
kubectl delete vm,secret,pvc,netpol -n kubevirt-sandboxes --all
# remove the namespace
kubectl delete namespace kubevirt-sandboxes
# remove the whole cluster
k3d cluster delete openshell-kubevirt
```

The demo gateway state lives in `.cache/gateway-kubevirt/` (sqlite DB + TLS
material); delete it to fully reset.

## Known gaps / follow-ups

- **Guest root mode is not implemented here.** The guest boots the
  capability-free boundary and the workload runs unprivileged. A privileged
  (true guest root) workload class for VM sandboxes is tracked separately and
  needs an in-guest kernel boundary this lane does not have.
- **What the outside boundary relies on**: the fence is only as good as the
  CNI's NetworkPolicy enforcement (k3d's built-in flannel + policy layer here),
  and the boundary channel is only as isolated as the dedicated topology. The
  P1 boundary-handle check (a fresh boundary attaching to a live generation
  ends it) and the R3 halt of a VM whose generation ended while the guest keeps
  running are the controls for a guest that resets in place: the reset ends the
  generation, the VM is halted, and the re-read bootstrap material is useless
  for an ended generation.
- **The bootstrap config disk is read once, then ejected (hygiene, not a
  control)**: the cloud-init disk (`/dev/vdb`) carries the full boundary
  bootstrap, including the boundary's private key and launch authentication.
  The guest init reads it exactly once and removes the PCI function backing it.
  A guest that regains control of the device (a rescan, or a reset) can read it
  again — cloudInitNoCloud volumes cannot be hot-unplugged in KubeVirt today —
  so the eject is hygiene, not a control, and it is not a boundary against
  anything the workload itself can do (the workload is unprivileged and holds
  no capability). Next step (not built here): deliver the bootstrap through a
  host-side one-shot channel — e.g. a hotpluggable data volume the driver
  detaches from the VM once the boundary is Ready, or an enrollment flow over
  the supervisor channel.
- **Guest console logs are guest output, never authoritative**: lines written
  to `/dev/ttyS0` appear verbatim in the launcher pod's `guest-console-log`
  container. Console output is diagnostic only; the authoritative record of
  sandbox behavior is the supervisor's OCSF event stream.
- **The root disk**: the containerDisk carries the pristine base (read-only
  device); the initramfs stacks a tmpfs overlay, so the workload can write
  anywhere in `/` at runtime. Across stop and start the root is **wiped** —
  every boot re-reads the image and starts fresh; only the workspace PVC
  (`/sandbox`, per-sandbox) persists. The workspace PVC is persistent,
  workload-writable input to every later session of the sandbox, so treat
  anything read from it as untrusted.
- **Image identity (digest pinning)**: the first boot uses the configured
  `guest_image` tag (the digest does not exist until something pulls it — the
  documented first-generation window). Once the launcher Pod has pulled the
  guest image, the driver pins the VM spec's containerDisk and kernelBoot
  images to the resolved `repo@sha256:<manifest digest>` on its 30-second
  reconcile tick, so starts after a tag move boot and claim the same digest,
  and a new create after the retag gets the new image. Side-loaded images (the
  k3d/ctr import path this demo uses) report a bare `sha256:` config digest
  with no repository, which is not pullable: those are never pinned — the tag
  stays and the sandbox surfaces an `ImagePin: False (NoRepositoryDigest)`
  condition. Registry-backed guest images (pulled from a real registry) pin
  cleanly.
- An unpullable guest image maps the sandbox to `Error` only after two minutes
  of pull backoff (`ImagePullBackOff` with a stale VMI not-ready condition):
  kubelet retries with exponential backoff, so an earlier verdict would flip
  slow-but-working registry pulls to `Error`. Below the threshold the state
  stays transient.
- The dedicated topology creates the namespace-wide supervisor egress policy
  (`openshell-sandbox-supervisors`, the supervisor half of the pod path's
  workload fence) once per namespace; it is shared infrastructure and is
  deliberately not deleted with any one sandbox. The per-sandbox virt-launcher
  fence plays the workload role, so the namespace-wide workload policy is not
  created for KubeVirt sandboxes.
- Single (shared) workspace mode; managed/operator modes are rejected.
- The chart's sandbox Role (and the managed-mode ClusterRole) carry the
  least-privilege KubeVirt rules: Secrets create/delete only (the bootstrap
  Secret is immutable per generation — `<vm>-boot-<generation>` — and its exact
  name and UID are recorded on the VM, so the driver never reads, lists, or
  patches a Secret), no listing of pods, Services, PVCs, or NetworkPolicies
  (companions are derived from the VM's name and recorded generation), and the
  fence reconciler restores drift with delete-and-recreate. The demo gateway
  itself runs on the host with the cluster-admin kubeconfig; step 5 above
  proves the chart's RBAC is sufficient.
- Networking: masquerade pod network only; the guest clamps its MTU to 1400 in
  `guest-init.sh` because the k3d flannel-vxlan pod network is 1450.
- No GPU passthrough (a GPU request is rejected at admission with a clear
  message — use the pod runtime for GPU workloads), no
  live-migration/VMI-replacement semantics.
- The sandbox's CPU and memory requests and limits map onto the VM: the
  effective CPU (limit, else request, else `cpu_cores`) rounded up to whole
  vCPUs the guest sees, the effective memory as the guest's RAM, and the
  requests/limits verbatim on the virt-launcher container (with the pod path's
  mirroring of an omitted request to the limit). Resource admission runs
  exactly as in the pod path, and a limit below its request or memory below
  the safe guest minimum (256Mi) is rejected at admission.
- A create interrupted between the Halted VM creation and its `Once` patch
  leaves the VM with the in-flight annotation; after ten minutes the driver
  maps it to a terminal create timeout (public `Error`), so it is visible and
  stoppable even when the gateway was restarted from a clean database and its
  own provisioning-deadline reclaim has no record to act on (the stop clears
  the annotation).
- Upstream context: kubernetes-sigs/agent-sandbox#1157 proposes a
  `runtimeBackend: VirtualMachine` Sandbox CR extension (unmerged POC fork). If
  that lands, the driver could switch from direct VM creation back to the
  Sandbox CR with a VM workload.

## Claims model

The KubeVirt boundary claims model follows the VM driver's approach:

- **Claims are a consistency check, not the anchor:** the boundary's
  confirmation claims (the VM UID, the fence UID and resourceVersion, the
  supervisor Pod UID) bind the guest's session to the objects the driver
  created, so a mismatch is detected. They are reported by the guest, so they
  can never *prove* anything on their own: the anchor is the driver's own
  Kubernetes reads — the VM, fence, and supervisor objects the driver
  get/list/patches through the API — and the fence the CNI enforces at the
  launcher pod. A guest that lies about a claim fails the consistency check
  (and is rejected); a guest that tells the truth gains nothing.
- **Claimed:** `kubevirt.vm_uid` (the VirtualMachine's real UID — the create
  builds the VM `Halted` first, captures its UID, and only then renders the
  boundary claims), `kubevirt.generation`, and `kubevirt.image_identity`. The
  dedicated topology additionally claims `kubevirt.supervisor_pod_uid` — the
  dedicated supervisor Pod's UID, mirroring the pod path's
  `kubernetes.supervisor_pod_uid` and re-bound on every start (each generation
  gets a fresh Pod). No control-policy UID is claimed.
- **Evidence:** the virt-launcher egress NetworkPolicy's UID and
  resourceVersion, projected against the generation via
  `ProvisioningEvidence::from_enforcement_evidence`. The expected fence (UID +
  rendered spec) is persisted on the VM at create; every start re-reads the
  NetworkPolicy and fails when the fence was deleted, replaced (UID changed),
  or its spec drifted. A resourceVersion-only change is accepted and
  re-captured.
- **Why the virt-launcher pod UID cannot be claimed:** KubeVirt creates that
  pod asynchronously from the VM template, so its UID does not exist when the
  boundary config is rendered.
- **The workload identity** is the guest image's unprivileged account
  (`10001:10001`), rendered into the boundary config and used by the guest init
  as the `launch-capability-free` arguments, so both sides read one source of
  truth. `kubevirt.generation` also makes the boundary a VM guest for policy
  identity purposes (`is_vm_guest`).

Who verifies the fence:

- the driver attests it by re-reading the NetworkPolicy each generation
  (`verify_fence` / `check_fence`), and the watch re-verifies every running
  sandbox on a 30-second interval, re-creating a drifted, replaced, or deleted
  fence from the persisted expectation and surfacing a `FenceRestored`
  condition;
- a namespace-wide default-deny NetworkPolicy
  (`openshell-kubevirt-launcher-isolation`) selects every virt-launcher pod in
  the sandbox namespace, so isolation never depends on a per-sandbox object's
  lifecycle — the per-sandbox fence and control policy only add allowances on
  top of that floor;
- inherent limitation: Kubernetes NetworkPolicy is additive, so an out-of-band
  policy that selects the launcher pod and allows more egress reopens egress,
  and a start still passes (the verification checks this driver's fence, not
  every policy in the namespace). The default-deny floor and the reconciler
  narrow the window to deliberate action; policy governance over the namespace
  is the production answer;
- because the expected fence spec is re-rendered from the *current* supervisor
  Service selector and port, a Helm upgrade that changes the supervisor's
  labels or port makes every existing KubeVirt sandbox fail start with a
  spec-drift Precondition error — fail-closed by design, so stop and restart
  sandboxes after such an upgrade;
- the boundary checks the evidence's generation binding (`contract.rs`);
- descriptor/config consistency is enforced at `isolation_protocol.rs` and on
  confirmation (`runtime.rs`);
- neither the boundary nor the supervisor can independently query the cluster.
