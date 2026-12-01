// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `KubeVirt` VM provisioning: the `VirtualMachine` itself plus the
//! supervisor, Secret and fence companions one create installs, and the
//! guest-image digest pin that keeps a moved tag from changing a later boot.

use crate::config::{KubernetesControlConnection, WorkspaceMode};
use crate::sandbox_runtime::{
    SandboxRuntimeNames, boundary_service_matches_mode, generate_proxy_ca_material,
    shared_instance_secret, supervisor_bootstrap_secret,
};
use crate::shared_supervisor::{
    ANNOTATION_SUPERVISOR_SESSION, ANNOTATION_SUPERVISOR_TOPOLOGY, GATEWAY_TOPOLOGY,
    SupervisorPlacement, supervisor_placement,
};
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod, Secret, Service};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::core::{DynamicObject, ObjectMeta};
use kube::{Client, Error as KubeError};
use openshell_core::driver_utils::{LABEL_SANDBOX_ID, openshell_sandbox_label_selector};
use openshell_core::proto::compute::v1::DriverSandbox as Sandbox;
use openshell_supervisor_control::LaunchError;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;
use tracing::{info, warn};

use super::kubevirt_fence::{
    COMPANION_DELETE_TIMEOUT, FENCE_RESTORED_ANNOTATION, kubevirt_supervisor_failure,
};
use super::{
    ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL, ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC,
    KUBE_API_TIMEOUT, KubernetesComputeDriver, KubernetesDriverError, is_kube_conflict,
    kubernetes_runtime_identity, parse_kubernetes_runtime_identity, pin_patch_to_checked_object,
    route_teardown_race, runtime_pod_owner, sandbox_id_from_object, sandbox_labels,
    shared_instance_registration_from_values,
};

/// Patch a `KubeVirt` `VirtualMachine` pinned to the object the caller
/// checked (H5: lifecycle checks must fence subsequent mutations).
///
/// Every patch carries the expected `metadata.uid` and the
/// `metadata.resourceVersion` from the same read, so the API server
/// rejects the write when the VM was replaced or concurrently modified.
/// A resourceVersion conflict is a transient race and is retried from a
/// fresh read; a UID change is not: the object the caller verified is
/// gone, so the operation aborts with a Precondition error rather than
/// falling back to a name-only write.
pub(super) async fn patch_kubevirt_vm_pinned_to_checked_uid(
    api: &Api<DynamicObject>,
    kube_name: &str,
    expected_vm_uid: &str,
    mut patch_for_resource_version: impl FnMut(&str) -> serde_json::Value,
) -> Result<DynamicObject, KubernetesDriverError> {
    let operation = async {
        loop {
            let current = api
                .get(kube_name)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            let resource_version = current
                .metadata
                .resource_version
                .as_deref()
                .unwrap_or_default()
                .to_string();
            let observed_uid = current.metadata.uid.as_deref().unwrap_or_default();
            if observed_uid != expected_vm_uid {
                return Err(KubernetesDriverError::Precondition(format!(
                    "VirtualMachine {kube_name} was replaced after it was checked: \
                     expected UID {expected_vm_uid}, found {observed_uid}"
                )));
            }
            let mut patch = patch_for_resource_version(&resource_version);
            pin_patch_to_checked_object(&mut patch, expected_vm_uid, &resource_version);
            match api
                .patch(kube_name, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(updated) => return Ok(updated),
                Err(error) if is_kube_conflict(&error) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(KubernetesDriverError::from_kube(error)),
            }
        }
    };
    tokio::time::timeout(KUBE_API_TIMEOUT, operation)
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s patching VirtualMachine {kube_name}",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
}

/// VMI phases grouped by namespace (managed mode lists VMs across
/// per-workspace namespaces).
pub(super) type VmiPhasesByNamespace = std::collections::HashMap<
    String,
    std::collections::HashMap<String, (Option<String>, Option<i64>)>,
>;

/// Digest-pin the guest image (M6, option A): once the launcher Pod has
/// pulled the guest image, pin the VM spec's containerDisk and kernelBoot
/// images to the resolved `repo@sha256:<manifest digest>` so starts after
/// a tag move boot the same image, and the image-identity claim (read from
/// the VM spec) carries the digest. A side-loaded image (k3d/ctr import)
/// reports a bare `sha256:<config digest>` with no repository, which is
/// not pullable: never patch those — record the unpinnable state so the
/// snapshot surfaces an `ImagePin` condition. The first generation boots the
/// configured tag (the digest does not exist until something pulls it) —
/// the documented first-boot window.
pub(super) async fn reconcile_kubevirt_image_pins(client: &Client, namespace: &str) {
    let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
    let selector = openshell_sandbox_label_selector();
    let Ok(list) = vm_api.list(&ListParams::default().labels(&selector)).await else {
        return;
    };
    for vm in list.items {
        if vm.metadata.deletion_timestamp.is_some() {
            continue;
        }
        let Some(kube_name) = vm.metadata.name.clone() else {
            continue;
        };
        let Ok(sandbox_id) = sandbox_id_from_object(&vm) else {
            continue;
        };
        // Already pinned (or the annotation says unpinnable): idempotent.
        let boot_image = crate::kubevirt::kubevirt_boot_image(&vm);
        let pinned = boot_image.contains("@sha256:");
        let marked_unpinnable = vm
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(crate::kubevirt::IMAGE_PIN_STATE_ANNOTATION))
            .map(String::as_str)
            == Some(crate::kubevirt::IMAGE_PIN_NO_REPOSITORY_DIGEST);
        if pinned || marked_unpinnable {
            continue;
        }
        // The launcher Pod's init containers carry the guest image.
        let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
        let pod_selector = format!("kubevirt.io=virt-launcher,{LABEL_SANDBOX_ID}={sandbox_id}");
        let Ok(pod_list) = pods
            .list(&ListParams::default().labels(&pod_selector))
            .await
        else {
            continue;
        };
        let Some(launcher) = pod_list.items.into_iter().next() else {
            continue;
        };
        match crate::kubevirt::guest_image_digest(&launcher, &boot_image) {
            crate::kubevirt::GuestImageDigest::Patch(pinned_ref) => {
                info!(
                    sandbox_id = %sandbox_id,
                    vm = %kube_name,
                    image = %pinned_ref,
                    "KubeVirt guest image resolved; pinning the VirtualMachine spec to the digest"
                );
                if let Err(error) =
                    pin_kubevirt_guest_image(client, namespace, &vm, &pinned_ref).await
                {
                    warn!(sandbox_id = %sandbox_id, %error, "KubeVirt image pin failed");
                }
            }
            crate::kubevirt::GuestImageDigest::SideLoaded => {
                warn!(
                    sandbox_id = %sandbox_id,
                    vm = %kube_name,
                    "KubeVirt guest image is side-loaded (no repository digest); the VirtualMachine \
                     keeps the configured tag and cannot be digest-pinned"
                );
                let patch = serde_json::json!({"metadata": {"annotations": {
                    crate::kubevirt::IMAGE_PIN_STATE_ANNOTATION:
                        crate::kubevirt::IMAGE_PIN_NO_REPOSITORY_DIGEST
                }}});
                let _ = vm_api
                    .patch(&kube_name, &PatchParams::default(), &Patch::Merge(&patch))
                    .await;
            }
            crate::kubevirt::GuestImageDigest::Absent => {
                // The launcher exists but no init container matching the
                // VM's guest image has reported an imageID yet. Transient
                // while the image pulls; if it persists (the pod spec and
                // the VM disagree, or the pull never completes), the VM
                // simply keeps the configured tag. Logged at warn ONCE per
                // VM: the reconciler runs every 30 seconds and an
                // unresolved digest never self-heals, so repeating would
                // only add noise.
                if kubevirt_absent_pin_warned(&kube_name) {
                    warn!(
                        sandbox_id = %sandbox_id,
                        vm = %kube_name,
                        "KubeVirt guest image digest not observed; the VirtualMachine keeps \
                         the configured tag (the pin is skipped)"
                    );
                }
            }
        }
    }
}

/// VMs already warned about an unresolved guest-image digest (once per VM;
/// see the Absent arm of the pin reconciler).
static KUBEVIRT_ABSENT_PIN_WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::OnceLock::new();

/// Whether this VM's unresolved-digest warning has not been emitted yet,
/// claiming it if so.
fn kubevirt_absent_pin_warned(kube_name: &str) -> bool {
    let warned = KUBEVIRT_ABSENT_PIN_WARNED.get_or_init(Default::default);
    let mut warned = warned.lock().unwrap();
    warned.insert(kube_name.to_string())
}

/// Patch one VM's containerDisk and kernelBoot images to the pinned
/// reference. The rootdisk volume's entry is resolved from the current
/// image, not assumed; merge patch replaces arrays wholesale, so the full
/// volumes array is sent with the one entry mutated.
async fn pin_kubevirt_guest_image(
    client: &Client,
    namespace: &str,
    vm: &DynamicObject,
    pinned_ref: &str,
) -> Result<(), String> {
    let kube_name = vm
        .metadata
        .name
        .clone()
        .ok_or("VirtualMachine has no name")?;
    let mut volumes = vm
        .data
        .pointer("/spec/template/spec/volumes")
        .and_then(serde_json::Value::as_array)
        .ok_or("VirtualMachine has no volumes")?
        .clone();
    let disk_index = volumes
        .iter()
        .position(|volume| {
            volume
                .pointer("/containerDisk/image")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|image| !image.contains("@sha256:"))
        })
        .ok_or("VirtualMachine has no unpinned containerDisk volume")?;
    volumes[disk_index]["containerDisk"]["image"] = serde_json::json!(pinned_ref);
    let patch = serde_json::json!({
        "spec": {"template": {"spec": {
            "volumes": volumes,
            "domain": {"firmware": {"kernelBoot": {"container": {
                "image": pinned_ref
            }}}}
        }}}
    });
    let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
    vm_api
        .patch(&kube_name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map(|_| ())
        .map_err(|error| format!("pin the guest image: {error}"))
}

/// Exactly one `VirtualMachine` must match the sandbox's selector; more/// Exactly one `VirtualMachine` must match the sandbox's selector; more/// Exactly one `VirtualMachine` must match the sandbox's selector; more
/// than one is an ambiguous identity the caller must not guess between.
pub(super) fn select_single_kubevirt_vm(
    objects: Vec<DynamicObject>,
) -> Result<DynamicObject, KubernetesDriverError> {
    let [object]: [DynamicObject; 1] = objects.try_into().map_err(|objects: Vec<_>| {
        if objects.is_empty() {
            KubernetesDriverError::NotFound
        } else {
            KubernetesDriverError::Precondition(
                "multiple VirtualMachines match the sandbox selector".to_string(),
            )
        }
    })?;
    Ok(object)
}

/// Exactly one `VirtualMachine` must match, and it must carry the persisted
/// runtime identity (namespace + VM UID) — the same guarantees the pod
/// path's start requires of its Sandbox resources.
pub(super) fn select_expected_kubevirt_vm(
    objects: Vec<DynamicObject>,
    encoded_expected_runtime_identity: &str,
) -> Result<DynamicObject, KubernetesDriverError> {
    let object = select_single_kubevirt_vm(objects)?;
    let expected = parse_kubernetes_runtime_identity(encoded_expected_runtime_identity)?;
    let namespace = object.metadata.namespace.as_deref().unwrap_or_default();
    let uid = object.metadata.uid.as_deref().unwrap_or_default();
    if namespace != expected.namespace || uid != expected.resource_uid {
        return Err(KubernetesDriverError::Precondition(
            "matched VirtualMachine does not match the persisted runtime identity".to_string(),
        ));
    }
    Ok(object)
}

/// Everything the post-VM provisioning of one `KubeVirt` create needs,
/// captured once so a single rollback in the caller covers every failure
/// point.
struct KubeVirtGeneration<'a> {
    sandbox: &'a Sandbox,
    namespace: &'a str,
    kube_name: &'a str,
    vm_uid: &'a str,
    placement: &'a SupervisorPlacement,
    shared_target: Option<crate::kubevirt_boundary::KubeVirtSupervisorTarget>,
    names: &'a SandboxRuntimeNames,
    main_process_spec: &'a str,
    log_level: &'a str,
    launch_authentication: &'a openshell_core::jwt::SandboxLaunchAuthentication,
    /// The guest image the rendered VM actually boots (M6: claimed, not
    /// the configured string).
    boot_image: String,
}

impl KubernetesComputeDriver {
    /// `KubeVirt` runtime mode: create the bootstrap Secret, workspace PVC
    /// and `VirtualMachine` for one sandbox. Returns the VM's UID as the
    /// opaque runtime identity (stable across stop/start).
    #[allow(clippy::similar_names)]
    pub(super) async fn create_kubevirt_sandbox(
        &self,
        sandbox: &Sandbox,
    ) -> Result<String, KubernetesDriverError> {
        // Shared mode renders into the configured sandbox namespace;
        // managed mode resolves the workspace's own namespace (created by
        // the shared pod-path logic above).
        let namespace = match self.config.workspace_mode {
            WorkspaceMode::Shared => crate::kubevirt::kubevirt_namespace(&self.config)
                .map_err(KubernetesDriverError::Precondition)?,
            WorkspaceMode::Managed | WorkspaceMode::Operator => match self.config.workspace_mode {
                WorkspaceMode::Managed => self.ensure_namespace(&sandbox.workspace).await?,
                WorkspaceMode::Operator => sandbox.workspace.clone(),
                WorkspaceMode::Shared => unreachable!(),
            },
        };
        crate::kubevirt::kubevirt_available(&self.client, &namespace)
            .await
            .map_err(KubernetesDriverError::Precondition)?;

        let kube_name = self
            .config
            .kube_resource_name(&sandbox.workspace, &sandbox.name);
        info!(
            sandbox_id = %sandbox.id,
            sandbox_name = %sandbox.name,
            namespace = %namespace,
            guest_image = %self.config.kubevirt.guest_image,
            "Creating KubeVirt VirtualMachine sandbox"
        );

        // Boundary bootstrap: when the sandbox spec carries launch
        // authentication, render the boundary-config bootstrap (config +
        // TLS + guest payload) instead of the legacy env-var userData.
        // The fence NetworkPolicy is created before the VM so the
        // boundary evidence can carry its UID.
        // W7: missing launch authentication is a Precondition error — the
        // boundary path requires it, and silently falling back to the
        // legacy env-var payload would put gateway material in the guest.
        let launch_authentication: openshell_core::jwt::SandboxLaunchAuthentication = {
            let spec = sandbox.spec.as_ref().ok_or_else(|| {
                KubernetesDriverError::Precondition("KubeVirt sandbox spec is required".to_string())
            })?;
            if spec.launch_authentication.is_empty() {
                return Err(KubernetesDriverError::Precondition(
                    "KubeVirt runtime requires launch authentication; the gateway did not                      provide it"
                        .to_string(),
                ));
            }
            crate::kubevirt::decode_launch_authentication(spec.launch_authentication.as_slice())
                .and_then(|opt| {
                    opt.ok_or_else(|| {
                        KubernetesDriverError::Precondition(
                            "launch authentication was non-empty but decoded to None".to_string(),
                        )
                    })
                })?
        };

        let vm_api = crate::kubevirt::virtual_machine_api(&self.client, &namespace);
        // The VM is the owning resource: if it already exists this sandbox
        // already exists.
        match tokio::time::timeout(KUBE_API_TIMEOUT, vm_api.get(&kube_name)).await {
            Ok(Ok(_)) => return Err(KubernetesDriverError::AlreadyExists),
            Ok(Err(KubeError::Api(err))) if err.code == 404 => {}
            Ok(Err(err)) => return Err(KubernetesDriverError::from_kube(err)),
            Err(_elapsed) => {
                return Err(KubernetesDriverError::Message(format!(
                    "timed out after {}s checking for existing VirtualMachine",
                    KUBE_API_TIMEOUT.as_secs()
                )));
            }
        }

        // The supervisor topology is decided exactly as the pod path decides
        // it: `supervisor_topology = "gateway"` (with its shared_supervisor
        // config) places the generation on the gateway's shared supervisor;
        // the default is a dedicated supervisor Pod per sandbox.
        let placement = self.new_generation_placement();
        let route = match &placement {
            SupervisorPlacement::Shared { route } => route.clone(),
            SupervisorPlacement::Dedicated => String::new(),
        };
        // X2: resolve the shared supervisor through the pod path's single
        // resolver (shared_supervisor_target) — authority
        // ({service}.{ns}.svc:{port}), ClusterIP, and pod selector — and
        // adapt it for the boundary renderers. No second resolver.
        let shared_target = match &placement {
            SupervisorPlacement::Shared { .. } => {
                let (_shared, target) = self.shared_supervisor_target().await?;
                Some(crate::kubevirt_boundary::KubeVirtSupervisorTarget::Shared {
                    authority: target.authority.clone(),
                    address: target.address,
                    route: route.clone(),
                    namespace: target.namespace.clone(),
                    pod_selector: target.selector.clone(),
                    port: target.address.port(),
                })
            }
            SupervisorPlacement::Dedicated => None,
        };

        let params = crate::kubevirt::KubeVirtSandboxParams {
            sandbox,
            config: &self.config,
            namespace: &namespace,
            kube_name: &kube_name,
            generation: &launch_authentication
                .supervisor
                .runtime_generation
                .to_string(),
        };
        // W6: create the VirtualMachine first with runStrategy Halted so
        // its UID is known before the boundary claims are rendered — the
        // cloudInitNoCloud volume references the bootstrap Secret by name
        // only, and KubeVirt resolves it when the VMI starts (after the
        // runStrategy patch to Once below), not when the VM object is
        // created. This lets vm_uid be the VM's real UID, as the claims
        // model decided.
        let mut vm = crate::kubevirt::render_virtual_machine(&params);
        vm.data["spec"]["runStrategy"] = serde_json::json!("Halted");
        // The in-flight annotation maps the Halted window to a
        // `Bootstrapping` condition (Provisioning), not `Suspended`
        // (Stopped, which would withdraw the supervisor instance this
        // create is about to register).
        vm.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(
                crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION.to_string(),
                openshell_core::time::now_ms().to_string(),
            );
        // The main process spec is encoded once at create and persisted on
        // the VM so the start path can re-register the shared instance
        // (the driver's start API does not carry the sandbox spec).
        let main_process_spec = openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
            sandbox.spec.as_ref(),
        )
        .map_err(|error| {
            KubernetesDriverError::InvalidArgument(format!("encode main process spec: {error}"))
        })?;
        let log_level = openshell_core::driver_utils::sandbox_log_level(sandbox, "info");
        let generation = launch_authentication
            .supervisor
            .runtime_generation
            .to_string();
        let names = SandboxRuntimeNames::for_generation(&sandbox.id, &generation);
        if let SupervisorPlacement::Shared { route } = &placement {
            // The recorded placement (shared topology + route) lets stop,
            // start, and delete dispatch on the sandbox's own topology.
            vm.metadata
                .annotations
                .get_or_insert_with(Default::default)
                .insert(
                    ANNOTATION_SUPERVISOR_TOPOLOGY.to_string(),
                    GATEWAY_TOPOLOGY.to_string(),
                );
            vm.metadata
                .annotations
                .get_or_insert_with(Default::default)
                .insert(ANNOTATION_SUPERVISOR_SESSION.to_string(), route.clone());
        }
        vm.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(
                ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC.to_string(),
                main_process_spec.clone(),
            );
        vm.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(
                ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL.to_string(),
                log_level.clone(),
            );
        let vm_uid: String = {
            let created_vm =
                tokio::time::timeout(KUBE_API_TIMEOUT, vm_api.create(&PostParams::default(), &vm))
                    .await
                    .map_err(|_| {
                        KubernetesDriverError::Message(format!(
                            "timed out after {}s creating VirtualMachine (Halted)",
                            KUBE_API_TIMEOUT.as_secs()
                        ))
                    })?;
            match created_vm {
                Ok(result) => {
                    info!(
                        sandbox_id = %sandbox.id,
                        sandbox_name = %sandbox.name,
                        "KubeVirt VirtualMachine created (Halted)"
                    );
                    result.metadata.uid.unwrap_or_else(|| kube_name.clone())
                }
                Err(KubeError::Api(err)) if err.code == 409 => {
                    return Err(KubernetesDriverError::AlreadyExists);
                }
                Err(err) => return Err(KubernetesDriverError::from_kube(err)),
            }
        };

        // Roll back everything this create made: the companions (fence,
        // bootstrap Secret, PVC, shared-instance Secret), the instance
        // registration, and the Halted VM itself (with a UID precondition,
        // so a concurrent create's replacement is never deleted). The
        // dedicated topology's supervisor Pod, Service, and control
        // NetworkPolicy are owned by the VM, so its deletion cascades them.
        let rollback_all = |created: Vec<crate::kubevirt::CreatedCompanion>, route: String| {
            let client = self.client.clone();
            let vm_api = vm_api.clone();
            let namespace = namespace.clone();
            let kube_name = kube_name.clone();
            let vm_uid = vm_uid.clone();
            let shared = self.shared_supervisor.clone();
            async move {
                crate::kubevirt::rollback_companions(&client, &namespace, &created).await;
                if !route.is_empty()
                    && let Some(shared) = &shared
                {
                    shared.supervision().withdraw(&route);
                }
                crate::kubevirt::delete_and_wait_with_uid(
                    &vm_api,
                    &kube_name,
                    "VirtualMachine",
                    &vm_uid,
                    COMPANION_DELETE_TIMEOUT,
                )
                .await
                .ok();
            }
        };

        // One fallible provisioning body: every failure point after the
        // Halted VM exists returns through here, so a single rollback
        // covers them all (the fence, bootstrap Secret, and PVC are also
        // owner-referenced to the VM, so Kubernetes GC cascades them even
        // if the gateway dies mid-create).
        let mut created: Vec<crate::kubevirt::CreatedCompanion> = Vec::new();
        let generation = KubeVirtGeneration {
            sandbox,
            namespace: &namespace,
            kube_name: &kube_name,
            vm_uid: &vm_uid,
            placement: &placement,
            shared_target,
            names: &names,
            main_process_spec: &main_process_spec,
            log_level: &log_level,
            launch_authentication: &launch_authentication,
            boot_image: crate::kubevirt::kubevirt_boot_image(&vm),
        };
        let supervisor_component = match self
            .provision_kubevirt_generation(&generation, &mut created)
            .await
        {
            Ok((component, _recorded)) => component,
            Err(error) => {
                rollback_all(created, route.clone()).await;
                return Err(error);
            }
        };

        // The runtime identity in the pod path's format: the VM's namespace
        // and UID plus the generation's supervisor identity component (the
        // shared route or the dedicated supervisor Pod's UID).
        Ok(kubernetes_runtime_identity(
            &namespace,
            &vm_uid,
            &supervisor_component,
        ))
    }

    /// Provision everything after the Halted `VirtualMachine` exists: the
    /// supervisor generation, the fence, the bootstrap Secret(s), the
    /// workspace PVC, and the `Once` patch. Returns the generation's
    /// supervisor identity component for the runtime identity plus the
    /// recorded companions (exact names and UIDs, written to the VM's
    /// companions annotation so later deletes need no read and no
    /// search). The caller owns the rollback; this body only appends to
    /// `created`.
    async fn provision_kubevirt_generation(
        &self,
        generation: &KubeVirtGeneration<'_>,
        created: &mut Vec<crate::kubevirt::CreatedCompanion>,
    ) -> Result<(String, crate::kubevirt::RecordedCompanions), KubernetesDriverError> {
        let sandbox = generation.sandbox;
        let namespace = generation.namespace;
        let kube_name = generation.kube_name;
        let vm_uid = generation.vm_uid;
        let placement = generation.placement;
        let names = generation.names;
        let vm_api = crate::kubevirt::virtual_machine_api(&self.client, namespace);
        // Every companion below is owner-referenced to the VM (H1): the VM
        // exists first, so Kubernetes GC removes the companions after the
        // VMI and virt-launcher pod terminate, and the egress fence always
        // outlives the workload it fences.
        let vm_owner = crate::sandbox_runtime::sandbox_owner_reference(
            "VirtualMachine",
            kube_name,
            vm_uid,
            "kubevirt.io/v1",
            false,
        );
        let route = match placement {
            SupervisorPlacement::Shared { route } => route.clone(),
            SupervisorPlacement::Dedicated => String::new(),
        };

        // H1: the namespace-wide virt-launcher isolation policy. It denies
        // all ingress and egress for every virt-launcher pod in the sandbox
        // namespace, so isolation never depends on a per-sandbox object's
        // lifecycle (a deleted or drifted fence cannot reopen egress; the
        // per-sandbox policies only add allowances on top of it).
        self.ensure_kubevirt_launcher_isolation(namespace).await?;

        // The dedicated supervisor generation: the pod path's per-sandbox
        // Service, the namespace-wide supervisor egress policy, the
        // pair-scoped control policy, and the gated supervisor Pod — all
        // owned by the VirtualMachine so Kubernetes GC cascades them.
        let supervisor_pod_uid = match placement {
            SupervisorPlacement::Dedicated => {
                let identity = self.resolve_sandbox_identity_in_namespace(namespace).await;
                self.create_kubevirt_supervisor_generation(
                    &sandbox.id,
                    &sandbox.name,
                    namespace,
                    names,
                    generation.main_process_spec,
                    generation.log_level,
                    vm_owner.clone(),
                    identity.0,
                    identity.1,
                )
                .await?
            }
            SupervisorPlacement::Shared { .. } => String::new(),
        };

        // The supervisor the fence admits and the boundary dials, resolved
        // per topology: the dedicated generation's own Service, or the
        // shared supervisor's Service with this sandbox's route.
        let supervisor = match placement {
            SupervisorPlacement::Dedicated => self
                .resolve_dedicated_kubevirt_target(
                    namespace,
                    names,
                    &sandbox.id,
                    &supervisor_pod_uid,
                )
                .await
                .map_err(KubernetesDriverError::Precondition)?,
            SupervisorPlacement::Shared { .. } => {
                generation.shared_target.clone().ok_or_else(|| {
                    KubernetesDriverError::Precondition(
                        "the shared supervisor target was not resolved".to_string(),
                    )
                })?
            }
        };

        // Create the fence NetworkPolicy. W8: it is a companion with its
        // UID, so every failure path below rolls it back.
        let bootstrap = {
            let fence_json = crate::kubevirt_boundary::render_fence(
                namespace,
                &sandbox.id,
                Some(&self.config.gateway_id),
                &supervisor,
            );
            let fence_api: Api<DynamicObject> = Api::namespaced_with(
                self.client.clone(),
                namespace,
                &crate::kubevirt_boundary::fence_api_resource(),
            );
            let fence_name = crate::kubevirt_boundary::fence_name(&sandbox.id);
            // Delete any orphaned fence and wait for it to be gone.
            crate::kubevirt::delete_and_wait(
                &fence_api,
                &fence_name,
                "egress fence",
                COMPANION_DELETE_TIMEOUT,
            )
            .await?;
            let mut fence_obj =
                DynamicObject::new(&fence_name, &crate::kubevirt_boundary::fence_api_resource());
            fence_obj.data = fence_json.clone();
            fence_obj.metadata.owner_references = Some(vec![vm_owner.clone()]);
            let created_fence_obj = tokio::time::timeout(
                KUBE_API_TIMEOUT,
                fence_api.create(&PostParams::default(), &fence_obj),
            )
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timed out after {}s creating the egress fence",
                    KUBE_API_TIMEOUT.as_secs()
                ))
            })?
            .map_err(KubernetesDriverError::from_kube)?;
            let fence_uid = created_fence_obj.metadata.uid.unwrap_or_default();
            let fence_rv = created_fence_obj
                .metadata
                .resource_version
                .unwrap_or_default();
            let fence_spec = fence_json["spec"].clone();
            created.push(crate::kubevirt::CreatedCompanion {
                resource: crate::kubevirt_boundary::fence_api_resource(),
                name: fence_name,
                uid: fence_uid.clone(),
            });

            // X1: persist the fence expectation (UID + rendered spec) on
            // the VM so the start path can verify the fence on every new
            // generation.
            let fence_expectation = crate::kubevirt_boundary::ExpectedFence {
                resource_version: fence_rv.clone(),
                spec: fence_spec.clone(),
                uid: fence_uid.clone(),
            }
            .to_annotation()
            .map_err(KubernetesDriverError::Precondition)?;
            let annotation_patch = serde_json::json!({
                "metadata": {"annotations": {
                    crate::kubevirt_boundary::FENCE_EXPECTATION_ANNOTATION: fence_expectation
                }}
            });
            tokio::time::timeout(
                KUBE_API_TIMEOUT,
                vm_api.patch(
                    kube_name,
                    &PatchParams::default(),
                    &Patch::Merge(&annotation_patch),
                ),
            )
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timed out persisting the fence expectation on VirtualMachine {kube_name}"
                ))
            })?
            .map_err(KubernetesDriverError::from_kube)?;

            // The bootstrap Secret's userData carries the boundary
            // bootstrap (base64 artifacts, workload identity, and the guest
            // mode the init launches in), rendered against the fence
            // evidence and the VM's real UID.
            crate::kubevirt_boundary::render_kubevirt_bootstrap(
                generation.launch_authentication,
                &sandbox.id,
                &sandbox.name,
                vm_uid,
                &generation.boot_image,
                &fence_uid,
                &fence_rv,
                fence_spec,
                &supervisor,
                self.config.kubevirt.guest_mode,
            )
            .map_err(KubernetesDriverError::Precondition)?
        };

        // Bootstrap Secret: the VM's cloudInitNoCloud volume references it
        // by name. The name is scoped to the launch generation
        // (<vm>-boot-g<generation>), so the Secret is immutable per
        // generation (H4: the driver never patches or reads a Secret).
        // An orphan from an out-of-band VM deletion is deleted and waited
        // for, so the recreate cannot collide with a terminating object.
        let generation_string = generation
            .launch_authentication
            .supervisor
            .runtime_generation
            .to_string();
        let core_secret_resource = ApiResource {
            group: String::new(),
            version: "v1".to_string(),
            api_version: "v1".to_string(),
            kind: "Secret".to_string(),
            plural: "secrets".to_string(),
        };
        let secret_api: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
        // H4: a plain delete — Secrets carry no finalizers, so the delete
        // completes when the API returns, and the driver must not GET a
        // Secret to poll its disappearance. A same-name object still
        // terminating surfaces as a create conflict (retryable).
        let secret_cleanup_api: Api<DynamicObject> =
            Api::namespaced_with(self.client.clone(), namespace, &core_secret_resource);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            secret_cleanup_api.delete(
                &crate::kubevirt::bootstrap_secret_name(kube_name, &generation_string),
                &DeleteParams::default(),
            ),
        )
        .await
        {
            Ok(_) | Err(_) => {}
        }
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some(crate::kubevirt::bootstrap_secret_name(
                    kube_name,
                    &generation_string,
                )),
                namespace: Some(namespace.to_string()),
                labels: Some(sandbox_labels(sandbox, Some(&self.config.gateway_id))),
                owner_references: Some(vec![vm_owner.clone()]),
                ..Default::default()
            },
            string_data: Some(BTreeMap::from([(
                "userData".to_string(),
                bootstrap.guest_payload.clone(),
            )])),
            type_: Some("Opaque".to_string()),
            ..Default::default()
        };
        let created_secret = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            secret_api.create(&PostParams::default(), &secret),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s creating bootstrap Secret",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|error| match error {
            KubeError::Api(err) if err.code == 409 => KubernetesDriverError::AlreadyExists,
            other => KubernetesDriverError::from_kube(other),
        })?;
        let created_secret_uid = created_secret.metadata.uid.clone().unwrap_or_default();
        created.push(crate::kubevirt::CreatedCompanion {
            resource: core_secret_resource,
            name: crate::kubevirt::bootstrap_secret_name(kube_name, &generation_string),
            uid: created_secret_uid.clone(),
        });

        if self.config.kubevirt.workspace_pvc {
            let core_pvc_resource = ApiResource {
                group: String::new(),
                version: "v1".to_string(),
                api_version: "v1".to_string(),
                kind: "PersistentVolumeClaim".to_string(),
                plural: "persistentvolumeclaims".to_string(),
            };
            let pvc_api: Api<PersistentVolumeClaim> =
                Api::namespaced(self.client.clone(), namespace);
            // Bound PVCs terminate slowly (pvc-protection finalizer plus
            // provisioner cleanup); wait out the deletion before recreating.
            crate::kubevirt::delete_and_wait(
                &Api::<DynamicObject>::namespaced_with(
                    self.client.clone(),
                    namespace,
                    &core_pvc_resource,
                ),
                &crate::kubevirt::workspace_pvc_name(kube_name),
                "workspace PVC",
                COMPANION_DELETE_TIMEOUT,
            )
            .await?;
            let mut pvc =
                crate::kubevirt::render_workspace_pvc(&crate::kubevirt::KubeVirtSandboxParams {
                    sandbox,
                    config: &self.config,
                    namespace,
                    kube_name,
                    generation: &generation_string,
                });
            pvc.metadata.owner_references = Some(vec![vm_owner.clone()]);
            let created_pvc = tokio::time::timeout(
                KUBE_API_TIMEOUT,
                pvc_api.create(&PostParams::default(), &pvc),
            )
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timed out after {}s creating workspace PVC",
                    KUBE_API_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|error| match error {
                // A concurrent create owns the claim; roll back
                // only what this create made.
                KubeError::Api(err) if err.code == 409 => KubernetesDriverError::AlreadyExists,
                other => KubernetesDriverError::from_kube(other),
            })?;
            created.push(crate::kubevirt::CreatedCompanion {
                resource: core_pvc_resource,
                name: crate::kubevirt::workspace_pvc_name(kube_name),
                uid: created_pvc.metadata.uid.unwrap_or_default(),
            });
        }

        let mut recorded_supervisor_secret = None;
        match placement {
            SupervisorPlacement::Dedicated => {
                // The dedicated generation's supervisor bootstrap Secret
                // (descriptor + auth bundle + proxy CA), owned by the
                // supervisor Pod; releasing the Pod's scheduling gate
                // starts the supervisor only after the fence and bootstrap
                // exist.
                let supervisor_secret_uid = self
                    .install_kubevirt_supervisor_secret(
                        namespace,
                        names,
                        &sandbox.id,
                        &supervisor_pod_uid,
                        &bootstrap,
                        generation.launch_authentication,
                    )
                    .await?;
                recorded_supervisor_secret = Some(crate::kubevirt::CompanionRecord {
                    name: names.supervisor_secret.clone(),
                    uid: supervisor_secret_uid,
                });
            }
            SupervisorPlacement::Shared { .. } => {
                // W4/X3: register the shared-supervisor instance. The
                // supervisor reads the instance Secret and serves this
                // sandbox's boundary on the allocated route; without this
                // registration the boundary's dial is refused.
                self.register_kubevirt_instance(
                    &route,
                    &sandbox.id,
                    &sandbox.name,
                    generation.main_process_spec.to_string(),
                    bootstrap.runtime_descriptor,
                    generation.launch_authentication.supervisor.clone(),
                    kube_name,
                    vm_uid,
                )
                .await?;
            }
        }

        // Start the VM: patch runStrategy from Halted to Once, clear the
        // in-flight annotation (a later Halted without it is a user stop),
        // and record the generation's companions (H4: exact names and UIDs
        // on the VM, so teardown and the next generation's turnover never
        // read or list the objects).
        // H5: the patch is pinned to the VM UID captured before the
        // companions were built, so a VM replaced under the same name
        // during provisioning is never booted.
        let recorded = crate::kubevirt::RecordedCompanions {
            boot_secret: crate::kubevirt::CompanionRecord {
                name: crate::kubevirt::bootstrap_secret_name(kube_name, &generation_string),
                uid: created_secret_uid,
            },
            supervisor_secret: recorded_supervisor_secret,
        };
        let companions_annotation = recorded.to_annotation();
        patch_kubevirt_vm_pinned_to_checked_uid(&vm_api, kube_name, vm_uid, |_| {
            serde_json::json!({
                "metadata": {
                    "annotations": {
                        crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION: null,
                        crate::kubevirt::COMPANIONS_ANNOTATION: companions_annotation,
                    }
                },
                "spec": {"runStrategy": "Once"}
            })
        })
        .await?;

        Ok((
            match placement {
                SupervisorPlacement::Shared { route } => route.clone(),
                SupervisorPlacement::Dedicated => supervisor_pod_uid,
            },
            recorded,
        ))
    }

    /// The supervisor identity component for a VM's runtime identity: the
    /// shared route, or the dedicated supervisor Pod's UID ("unknown"
    /// still parses — only the namespace and VM UID are verified).
    pub(super) async fn kubevirt_supervisor_component(
        &self,
        object: &DynamicObject,
        namespace: &str,
    ) -> String {
        match Self::kubevirt_recorded_placement(object) {
            Ok(SupervisorPlacement::Shared { route }) => route,
            Ok(SupervisorPlacement::Dedicated) => {
                let Some(sandbox_id) = sandbox_id_from_object(object).ok() else {
                    return "unknown".to_string();
                };
                let names = SandboxRuntimeNames::new(&sandbox_id);
                let pods: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
                pods.get_opt(&names.supervisor_pod)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|pod| pod.metadata.uid)
                    .unwrap_or_else(|| "unknown".to_string())
            }
            Err(_) => "unknown".to_string(),
        }
    }

    /// The recorded supervisor placement of a `KubeVirt` sandbox. New VMs
    /// carry the pod path's topology annotation; VMs created before it
    /// carry only the shared route annotation, which is treated as shared
    /// so a restart under this driver keeps dispatching them correctly.
    pub(super) fn kubevirt_recorded_placement(
        object: &DynamicObject,
    ) -> Result<SupervisorPlacement, KubernetesDriverError> {
        if let Some(route) = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_SUPERVISOR_SESSION))
        {
            return Ok(SupervisorPlacement::Shared {
                route: route.clone(),
            });
        }
        supervisor_placement(object)
    }

    /// Provision one dedicated supervisor generation for a `KubeVirt`
    /// sandbox: the pod path's per-sandbox boundary Service, the
    /// namespace-wide supervisor egress policy, the pair-scoped control
    /// policy, and the gated supervisor Pod — all through the pod path's
    /// own renderers, owned by the `VirtualMachine` so Kubernetes GC
    /// cascades them. Returns the supervisor Pod's UID (claimed by the
    /// boundary as `kubevirt.supervisor_pod_uid`).
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(super) async fn create_kubevirt_supervisor_generation(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        namespace: &str,
        names: &SandboxRuntimeNames,
        main_process_spec: &str,
        log_level: &str,
        owner: OwnerReference,
        agent_uid: u32,
        agent_gid: u32,
    ) -> Result<String, KubernetesDriverError> {
        self.ensure_kubevirt_supervisor_networking(sandbox_id, namespace, names, owner.clone())
            .await?;
        // The gated supervisor Pod, created before the bootstrap Secret so
        // its UID can be claimed; it stays scheduled-gated until the fence,
        // bootstrap Secret, and workload config are in place.
        let staged = self.read_staged_bootstrap_material().await?;
        self.create_sandbox_runtime_supervisor(
            namespace,
            names,
            sandbox_id,
            sandbox_name,
            owner,
            agent_uid,
            agent_gid,
            main_process_spec,
            log_level,
            staged.upstream_proxy_ca_bundle.is_some(),
        )
        .await
    }
}

impl KubernetesComputeDriver {
    /// Resolve the dedicated supervisor target for a `KubeVirt` sandbox:
    /// the per-sandbox Service's authority, `ClusterIP`, and pod selector
    /// (read from the live Service, never hard-coded), plus the supervisor
    /// Pod's UID for the boundary claim.
    pub(super) async fn resolve_dedicated_kubevirt_target(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        supervisor_pod_uid: &str,
    ) -> Result<crate::kubevirt_boundary::KubeVirtSupervisorTarget, String> {
        let services = Api::<Service>::namespaced(self.client.clone(), namespace);
        let service_name = &names.supervisor_service;
        let service = tokio::time::timeout(KUBE_API_TIMEOUT, services.get(service_name))
            .await
            .map_err(|_| format!("timed out reading boundary Service {service_name}"))?
            .map_err(|error| format!("read boundary Service {service_name}: {error}"))?;
        if !boundary_service_matches_mode(
            &service,
            sandbox_id,
            KubernetesControlConnection::RuntimeInitiated,
        ) {
            return Err(format!(
                "boundary Service {service_name} does not select the runtime-initiated supervisor listener"
            ));
        }
        let port = self.config.sandbox_runtime.boundary_port;
        let cluster_ip = service
            .spec
            .as_ref()
            .and_then(|spec| spec.cluster_ip.clone())
            .filter(|ip| ip != "None")
            .ok_or_else(|| format!("boundary Service {service_name} has no ClusterIP"))?;
        let address: std::net::SocketAddr = format!("{cluster_ip}:{port}")
            .parse()
            .map_err(|error| format!("invalid boundary Service ClusterIP: {error}"))?;
        let pod_selector = service
            .spec
            .and_then(|spec| spec.selector)
            .ok_or_else(|| format!("boundary Service {service_name} has no pod selector"))?;
        Ok(
            crate::kubevirt_boundary::KubeVirtSupervisorTarget::Dedicated {
                authority: format!("{service_name}.{namespace}.svc:{port}"),
                address,
                supervisor_pod_uid: supervisor_pod_uid.to_string(),
                pod_selector,
                port,
            },
        )
    }

    /// Install the dedicated supervisor generation's bootstrap Secret
    /// (runtime descriptor, auth bundle, proxy CA, staged client TLS) owned
    /// by the supervisor Pod, stage the generation's image-pull Secret
    /// copies, and release the supervisor Pod's scheduling gate.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn install_kubevirt_supervisor_secret(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        supervisor_pod_uid: &str,
        bootstrap: &crate::kubevirt_boundary::KubeVirtBootstrap,
        launch_authentication: &openshell_core::jwt::SandboxLaunchAuthentication,
    ) -> Result<String, KubernetesDriverError> {
        let staged = self.read_staged_bootstrap_material().await?;
        let proxy_ca = generate_proxy_ca_material().map_err(KubernetesDriverError::Message)?;
        let descriptor = bootstrap
            .runtime_descriptor
            .backend_descriptor()
            .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
        let supervisor_owner = runtime_pod_owner(&names.supervisor_pod, supervisor_pod_uid);
        let supervisor_secret = supervisor_bootstrap_secret(
            namespace,
            names,
            sandbox_id,
            descriptor.payload,
            serde_json::to_vec(&launch_authentication.supervisor).map_err(|error| {
                KubernetesDriverError::Message(format!("encode supervisor auth bundle: {error}"))
            })?,
            proxy_ca.certificate_pem.into_bytes(),
            proxy_ca.private_key_pem.into_bytes(),
            staged.upstream_proxy_ca_bundle,
            staged.client_tls,
            supervisor_owner.clone(),
        );
        let secrets = Api::<Secret>::namespaced(self.client.clone(), namespace);
        // A retried generation can find this generation's (immutable)
        // bootstrap Secret already present; replace it so the material
        // always matches this attempt.
        let created_supervisor_secret = match secrets
            .create(&PostParams::default(), &supervisor_secret)
            .await
        {
            Ok(created) => created,
            Err(KubeError::Api(err)) if err.code == 409 => {
                // H4: a leftover from an earlier attempt of this same
                // generation is deleted by exact name (no read — the
                // name is generation-scoped, so a foreign object under
                // it is pathological) and the create retried.
                let _ = secrets
                    .delete(&names.supervisor_secret, &DeleteParams::default())
                    .await;
                secrets
                    .create(&PostParams::default(), &supervisor_secret)
                    .await
                    .map_err(KubernetesDriverError::from_kube)?
            }
            Err(err) => return Err(KubernetesDriverError::from_kube(err)),
        };
        let supervisor_secret_uid = created_supervisor_secret.metadata.uid.unwrap_or_default();
        self.create_generation_image_pull_secrets(
            namespace,
            names,
            sandbox_id,
            vec![supervisor_owner],
        )
        .await?;
        // Start the supervisor only now that its bootstrap exists.
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        pods.patch(
            &names.supervisor_pod,
            &PatchParams::default(),
            &Patch::Merge(&serde_json::json!({"spec": {"schedulingGates": []}})),
        )
        .await
        .map_err(KubernetesDriverError::from_kube)?;
        Ok(supervisor_secret_uid)
    }

    /// X3: register (or re-register) the shared-supervisor instance for a
    /// `KubeVirt` sandbox generation. Shared by create (initial launch) and
    /// start (new generation on the same route): the registration goes
    /// through the coordinator's `SharedSupervision::launch` (validate →
    /// persist via `shared_instance_secret` → place → assign) and the
    /// instance Secret is owned by the `VirtualMachine` so Kubernetes GC
    /// cascades it.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn register_kubevirt_instance(
        &self,
        route: &str,
        sandbox_id: &str,
        sandbox_name: &str,
        main_process_spec: String,
        runtime_descriptor: openshell_sandbox_backend::boundary_protocol::SandboxRuntimeDescriptor,
        supervisor_auth: openshell_core::jwt::SupervisorAuthBundle,
        vm_name: &str,
        vm_uid: &str,
    ) -> Result<(), KubernetesDriverError> {
        let (shared, _target) = self.shared_supervisor_target().await?;
        let namespace = crate::kubevirt::kubevirt_namespace(&self.config)
            .map_err(KubernetesDriverError::Precondition)?;
        let proxy_ca = generate_proxy_ca_material().map_err(KubernetesDriverError::Message)?;
        let registration = shared_instance_registration_from_values(
            route,
            sandbox_id,
            sandbox_name,
            main_process_spec,
            &self.config.kubevirt.guest_image,
            runtime_descriptor,
            supervisor_auth,
            proxy_ca,
        );
        let generation = registration.runtime_descriptor.generation.clone();
        let names = SandboxRuntimeNames::for_generation(sandbox_id, &generation);
        let instance_owner = crate::sandbox_runtime::sandbox_owner_reference(
            "VirtualMachine",
            vm_name,
            vm_uid,
            "kubevirt.io/v1",
            true,
        );
        let secrets = Api::<Secret>::namespaced(self.client.clone(), &namespace);
        let namespace_for_secret = namespace.clone();
        let sandbox_id_for_secret = sandbox_id.to_string();
        let mut attempts = 0u8;
        loop {
            attempts += 1;
            let secrets = secrets.clone();
            let namespace = namespace_for_secret.clone();
            let names = names.clone();
            let sandbox_id = sandbox_id_for_secret.clone();
            let owner = instance_owner.clone();
            let launch_result = shared
                .supervision()
                .launch(&registration, move |launch_material| {
                    let secrets = secrets.clone();
                    let namespace = namespace.clone();
                    let names = names.clone();
                    let sandbox_id = sandbox_id.clone();
                    let owner = owner;
                    async move {
                        let secret = shared_instance_secret(
                            &namespace,
                            &names,
                            &sandbox_id,
                            launch_material,
                            owner,
                        );
                        // A retried launch can find this generation's
                        // (immutable) instance Secret already created by
                        // the earlier attempt's persist; replace it so the
                        // material always matches this attempt.
                        if let Err(KubeError::Api(err)) =
                            secrets.create(&PostParams::default(), &secret).await
                        {
                            if err.code != 409 {
                                return Err(KubernetesDriverError::from_kube(KubeError::Api(err)));
                            }
                            let _ = secrets
                                .delete(
                                    &secret.metadata.name.clone().unwrap_or_default(),
                                    &DeleteParams::default(),
                                )
                                .await;
                            secrets
                                .create(&PostParams::default(), &secret)
                                .await
                                .map(|_| ())
                                .map_err(KubernetesDriverError::from_kube)?;
                        }
                        Ok(())
                    }
                })
                .await;
            let error = match launch_result {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            let retryable = matches!(
                &error,
                LaunchError::Unplaced(reason) if route_teardown_race(reason)
            );
            if retryable && attempts < 12 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            return Err(match error {
                LaunchError::Persist(error) => error,
                LaunchError::Refused(error) => {
                    KubernetesDriverError::Precondition(error.to_string())
                }
                LaunchError::Unplaced(reason) => KubernetesDriverError::Precondition(reason),
                LaunchError::Invalid(error) => KubernetesDriverError::Message(error.to_string()),
            });
        }
    }

    /// `KubeVirt` runtime mode lookup by sandbox-id label.
    pub(super) async fn get_kubevirt_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<Sandbox>, String> {
        let namespace = self
            .kubevirt_sandbox_namespace(sandbox_id)
            .await
            .map_err(|error| error.to_string())?;
        let api = crate::kubevirt::virtual_machine_api(&self.client, &namespace);
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let list = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.list(&ListParams::default().labels(&selector)),
        )
        .await
        .map_err(|_| {
            format!(
                "timed out after {}s waiting for Kubernetes API",
                KUBE_API_TIMEOUT.as_secs()
            )
        })?
        .map_err(|err| err.to_string())?;
        let Some(vm) = list.items.into_iter().next() else {
            return Ok(None);
        };
        let vmi_state = self
            .kubevirt_vmi_state(&namespace, vm.metadata.name.as_deref().unwrap_or_default())
            .await
            .unwrap_or((None, None));
        let supervisor_failure = kubevirt_supervisor_failure(&self.client, &namespace, &vm).await;
        let fence_restored = vm
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(FENCE_RESTORED_ANNOTATION))
            .cloned();
        Ok(crate::kubevirt::sandbox_from_vm_object_with_runtime(
            &namespace,
            vm,
            vmi_state.0.as_deref(),
            supervisor_failure.as_deref(),
            fence_restored.as_deref(),
            vmi_state.1,
        )
        .ok()
        .map(|(_, sandbox)| sandbox))
    }

    /// Phase of the paired `VirtualMachineInstance` (same name as the VM),
    /// when it exists. `None` covers both a missing and an unreadable VMI.
    pub(super) async fn kubevirt_vmi_phase(
        &self,
        namespace: &str,
        kube_name: &str,
    ) -> Option<String> {
        self.kubevirt_vmi_state(namespace, kube_name).await?.0
    }

    /// The paired VMI's phase and its not-ready-since time (Unix ms, from
    /// the `Ready` condition's `lastTransitionTime` — used by the snapshot's
    /// image-pull-backoff terminal rule, L4).
    async fn kubevirt_vmi_state(
        &self,
        namespace: &str,
        kube_name: &str,
    ) -> Option<(Option<String>, Option<i64>)> {
        let api = crate::kubevirt::virtual_machine_instance_api(&self.client, namespace);
        let vmi = tokio::time::timeout(KUBE_API_TIMEOUT, api.get(kube_name))
            .await
            .ok()?
            .ok()?;
        let phase = vmi
            .data
            .get("status")
            .and_then(|status| status.get("phase"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        Some((phase, crate::kubevirt::vmi_not_ready_since_ms(&vmi)))
    }

    /// Map of VM name -> VMI phase for all driver-owned VMIs matching
    /// `selector` (the VMI carries the VM template labels).
    pub(super) async fn kubevirt_vmi_phases(
        &self,
        namespace: &str,
        selector: &str,
    ) -> std::collections::HashMap<String, (Option<String>, Option<i64>)> {
        let api = crate::kubevirt::virtual_machine_instance_api(&self.client, namespace);
        let Ok(list) = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.list(&ListParams::default().labels(selector)),
        )
        .await
        else {
            return std::collections::HashMap::new();
        };
        let Ok(list) = list else {
            return std::collections::HashMap::new();
        };
        list.items
            .into_iter()
            .filter_map(|vmi| {
                let not_ready_since = crate::kubevirt::vmi_not_ready_since_ms(&vmi);
                let name = vmi.metadata.name?;
                let phase = vmi
                    .data
                    .get("status")
                    .and_then(|status| status.get("phase"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                Some((name, (phase, not_ready_since)))
            })
            .collect()
    }

    /// `KubeVirt` runtime mode start: boot the VM. A simple `Once` patch
    /// boots a halted or never-started VM, but a completed `Once` VMI makes
    /// `Once` -> `Once` a silent no-op, so a not-ready `Once` VM is bounced
    /// through `Halted` first.
    /// Resolve the namespace a `KubeVirt` sandbox's VM lives in: the
    /// configured sandbox namespace in shared mode; in managed mode the
    /// per-workspace namespace, discovered from the VM carrying the
    /// sandbox-id label (cluster-wide list).
    #[allow(clippy::similar_names)]
    pub(super) async fn kubevirt_sandbox_namespace(
        &self,
        sandbox_id: &str,
    ) -> Result<String, KubernetesDriverError> {
        crate::kubevirt::discover_kubevirt_namespace(
            &self.client,
            &self.config,
            sandbox_id,
            &self.sandbox_lookup_selector(sandbox_id),
        )
        .await
    }
}
