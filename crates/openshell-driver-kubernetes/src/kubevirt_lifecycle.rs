// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `KubeVirt` start, stop, delete and watch, mapped onto `VirtualMachine`
//! and `VirtualMachineInstance` state.

use crate::config::WorkspaceMode;
use crate::sandbox_runtime::SandboxRuntimeNames;
use crate::shared_supervisor::SupervisorPlacement;
use futures::StreamExt;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Api, ApiResource, DeleteParams, ListParams, PostParams, Preconditions};
use kube::core::{DynamicObject, ObjectMeta};
use kube::runtime::watcher::{self, Event};
use kube::{Client, Error as KubeError};
use openshell_core::driver_utils::{
    LABEL_SANDBOX_NAME, LABEL_SANDBOX_WORKSPACE, openshell_sandbox_label_selector,
};
use openshell_core::proto::compute::v1::{
    WatchSandboxesDeletedEvent, WatchSandboxesEvent, WatchSandboxesSandboxEvent,
    watch_sandboxes_event,
};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tracing::{debug, info, warn};

use super::kubevirt_fence::{
    FENCE_RECONCILE_INTERVAL, FENCE_RESTORED_ANNOTATION, KubeVirtReconcileConfig,
    ensure_kubevirt_launcher_isolation_with, kubevirt_supervisor_failure,
    reconcile_kubevirt_fences,
};
use super::kubevirt_vm::{
    patch_kubevirt_vm_pinned_to_checked_uid, reconcile_kubevirt_image_pins,
    select_expected_kubevirt_vm, select_single_kubevirt_vm,
};
use super::{
    ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL, ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC,
    KUBE_API_TIMEOUT, KubernetesComputeDriver, KubernetesDriverError, WatchStream,
    is_openshell_managed, kubernetes_runtime_identity, kubevirt_restart_labels,
    recovering_watcher_stream, sandbox_id_from_object,
};

/// Whether the object's ownerReferences include the expected owner UID.
fn owner_reference_matches(
    owner_references: &Option<Vec<OwnerReference>>,
    expected_uid: &str,
) -> bool {
    owner_references
        .as_ref()
        .is_some_and(|owners| owners.iter().any(|owner| owner.uid == expected_uid))
}

/// Upper bound on waiting for a dead `VirtualMachineInstance` to terminate
/// during the start-path halt bounce.
const VMI_TERMINATION_TIMEOUT: Duration = Duration::from_mins(2);

impl KubernetesComputeDriver {
    #[allow(clippy::similar_names)]
    pub(super) async fn start_kubevirt_sandbox(
        &self,
        sandbox_id: &str,
        encoded_authentication: &[u8],
        encoded_expected_runtime_identity: &str,
    ) -> Result<String, KubernetesDriverError> {
        let namespace = self.kubevirt_sandbox_namespace(sandbox_id).await?;
        let api = crate::kubevirt::virtual_machine_api(&self.client, &namespace);
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let list = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.list(&ListParams::default().labels(&selector)),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s waiting for Kubernetes API",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
        .map_err(KubernetesDriverError::from_kube)?;
        // Exactly one VM may match the sandbox's label selector, and it
        // must carry the persisted runtime identity (namespace + VM UID) —
        // the same guarantees the pod path's start requires.
        let object = select_expected_kubevirt_vm(list.items, encoded_expected_runtime_identity)?;
        let kube_name = object.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message("VirtualMachine has no name".to_string())
        })?;
        let vm_uid = object.metadata.uid.clone().unwrap_or_default();
        let run_strategy = object
            .data
            .get("spec")
            .and_then(|spec| spec.get("runStrategy"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Once");

        // M4: decide the start plan before any side effect. A live or
        // booting VMI makes start idempotent — no supervisor Pod is
        // recreated, no Secret rewritten, no instance re-registered.
        let vm_ready = object
            .data
            .get("status")
            .and_then(|status| status.get("ready"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let printable_status = object
            .data
            .get("status")
            .and_then(|status| status.get("printableStatus"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let vmi_phase = self.kubevirt_vmi_phase(&namespace, &kube_name).await;
        let plan = crate::kubevirt::kubevirt_start_plan(
            run_strategy,
            vm_ready,
            vmi_phase.as_deref(),
            printable_status,
        );
        if plan == crate::kubevirt::KubeVirtStartPlan::AlreadyRunning {
            info!(
                sandbox_id,
                vm = %kube_name,
                vmi_phase = vmi_phase.as_deref().unwrap_or("absent"),
                "KubeVirt start is idempotent: the VirtualMachineInstance is live or booting"
            );
            // The gateway persists start's return as the runtime identity;
            // return the full identity, not a bare VM UID, or the next
            // start cannot parse it (M6 regression).
            let component = self
                .kubevirt_supervisor_component(&object, &namespace)
                .await;
            return Ok(kubernetes_runtime_identity(&namespace, &vm_uid, &component));
        }

        // H1: keep the isolation floor present across starts (the
        // reconciler also restores it while running).
        self.ensure_kubevirt_launcher_isolation(&namespace).await?;

        // Refresh the guest's launch credentials before booting: the
        // create-time token frozen in the bootstrap Secret expires under
        // the gateway's JWT TTL, leaving a restarted sandbox provisioning
        // forever. The gateway mints fresh launch credentials for every
        // start. A malformed bundle is an error rather than a silent
        // fallback to the stale token.
        let authentication =
            match crate::kubevirt::decode_launch_authentication(encoded_authentication) {
                Ok(Some(authentication)) => authentication,
                Ok(None) => {
                    return Err(KubernetesDriverError::Precondition(
                        "start carried no launch authentication; the guest cannot re-provision \
                     its boundary credentials"
                            .to_string(),
                    ));
                }
                Err(error) => return Err(error),
            };

        // The recorded placement decides the topology exactly as the pod
        // path's start does: a shared generation re-registers its route; a
        // dedicated generation gets a fresh supervisor Pod (and a new
        // `kubevirt.supervisor_pod_uid` claim).
        let placement = Self::kubevirt_recorded_placement(&object)?;

        // X4: the sandbox identity comes from the VM's labels
        // (sandbox_labels puts them there at create), not annotations.
        let sandbox_name = object
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_NAME))
            .cloned()
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "VirtualMachine is missing its OpenShell sandbox name label".to_string(),
                )
            })?;

        let object_workspace = object
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_WORKSPACE))
            .cloned()
            .unwrap_or_else(|| "default".to_string());
        let generation = authentication.supervisor.runtime_generation.to_string();
        let names = SandboxRuntimeNames::for_generation(sandbox_id, &generation);

        // The supervisor the fence is verified against and the boundary
        // dials, per topology.
        let mut supervisor = match &placement {
            SupervisorPlacement::Shared { route } => {
                // X2: resolve the shared supervisor through the pod path's
                // single resolver. A missing shared supervisor is a
                // Precondition error — the boundary's dial would be refused.
                let (_shared, target) = self.shared_supervisor_target().await?;
                crate::kubevirt_boundary::KubeVirtSupervisorTarget::Shared {
                    authority: target.authority.clone(),
                    address: target.address,
                    route: route.clone(),
                    namespace: target.namespace.clone(),
                    pod_selector: target.selector.clone(),
                    port: target.address.port(),
                }
            }
            SupervisorPlacement::Dedicated => {
                // The dedicated generation's Service and selector are
                // stable across generations; the supervisor Pod UID is
                // bound after the new Pod exists, below. A Service deleted
                // out of band (under a running sandbox) is re-created here
                // — create-or-validate — so the start does not wedge on a
                // NotFound boundary Service.
                let owner = crate::sandbox_runtime::sandbox_owner_reference(
                    "VirtualMachine",
                    &kube_name,
                    &vm_uid,
                    "kubevirt.io/v1",
                    false,
                );
                self.ensure_kubevirt_supervisor_networking(sandbox_id, &namespace, &names, owner)
                    .await?;
                self.resolve_dedicated_kubevirt_target(&namespace, &names, sandbox_id, "")
                    .await
                    .map_err(KubernetesDriverError::Precondition)?
            }
        };

        // X1: verify the fence on every new generation. The expected UID
        // was persisted on the VM at create; the expected spec is freshly
        // rendered from the current supervisor target, so a fence edited
        // to widen egress (same UID, drifted spec) or replaced (new UID)
        // fails the start. A resourceVersion-only change is accepted and
        // re-captured into the new evidence.
        let persisted_expectation = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| {
                annotations.get(crate::kubevirt_boundary::FENCE_EXPECTATION_ANNOTATION)
            })
            .map(|value| crate::kubevirt_boundary::ExpectedFence::from_annotation(value))
            .transpose()
            .map_err(KubernetesDriverError::Precondition)?
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "VirtualMachine is missing its persisted fence expectation; the fence \
                     cannot be verified for this generation"
                        .to_string(),
                )
            })?;
        let expected_fence = crate::kubevirt_boundary::ExpectedFence {
            resource_version: persisted_expectation.resource_version.clone(),
            spec: crate::kubevirt_boundary::render_fence(
                &namespace,
                sandbox_id,
                Some(&self.config.gateway_id),
                &supervisor,
            )["spec"]
                .clone(),
            uid: persisted_expectation.uid.clone(),
        };
        let fence = crate::kubevirt_boundary::verify_fence(
            &self.client,
            &namespace,
            sandbox_id,
            &expected_fence,
        )
        .await
        .map_err(KubernetesDriverError::Precondition)?;

        // The main process spec and log level are persisted at create; the
        // dedicated generation's supervisor Pod needs both again.
        let main_process_spec = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC))
            .cloned()
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "VirtualMachine is missing its persisted main process spec; the supervisor \
                     generation cannot be re-created"
                        .to_string(),
                )
            })?;
        let log_level = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL))
            .cloned()
            .unwrap_or_else(|| "info".to_string());

        // A dedicated generation starts with a fresh supervisor Pod (new
        // UID, new generation Secret), exactly as the pod path's start
        // re-creates the supervisor Pod.
        let mut supervisor_pod_uid = String::new();
        if matches!(&placement, SupervisorPlacement::Dedicated) {
            self.delete_sandbox_runtime_supervisor_pod(sandbox_id, &namespace)
                .await?;
            let owner = crate::sandbox_runtime::sandbox_owner_reference(
                "VirtualMachine",
                &kube_name,
                &vm_uid,
                "kubevirt.io/v1",
                false,
            );
            let (agent_uid, agent_gid, _) =
                self.resolve_sandbox_identity_in_namespace(&namespace).await;
            let pod_uid = self
                .create_kubevirt_supervisor_generation(
                    sandbox_id,
                    &sandbox_name,
                    &namespace,
                    &names,
                    &main_process_spec,
                    &log_level,
                    owner,
                    agent_uid,
                    agent_gid,
                )
                .await?;
            supervisor_pod_uid = pod_uid;
            supervisor = self
                .resolve_dedicated_kubevirt_target(
                    &namespace,
                    &names,
                    sandbox_id,
                    &supervisor_pod_uid,
                )
                .await
                .map_err(KubernetesDriverError::Precondition)?;
        }

        // Re-render the bootstrap for this generation: the claims use the
        // VM's real UID (W6), the recorded route (shared) or the new
        // supervisor Pod UID (dedicated), and the evidence carries the
        // verified fence's current RV.
        // M6: the image identity claims the image the VM actually boots
        // (its kernelBoot containerDisk), not the configured string.
        let boot_image = crate::kubevirt::kubevirt_boot_image(&object);
        let bootstrap = crate::kubevirt_boundary::render_kubevirt_bootstrap(
            &authentication,
            sandbox_id,
            &sandbox_name,
            &vm_uid,
            &boot_image,
            &fence.uid,
            &fence.resource_version,
            fence.spec,
            &supervisor,
            self.config.kubevirt.guest_mode,
        )
        .map_err(KubernetesDriverError::Precondition)?;

        // H4: the bootstrap Secret is immutable per generation — a start
        // never patches (or reads) a Secret. The new generation's Secret
        // is created under its generation-scoped name; the VM's
        // cloudInitNoCloud volume is pointed at it by the release patch
        // below, and the previous generation's Secret is deleted by
        // exact name with a UID precondition taken from the companions
        // annotation. A same-name leftover from a retried start of this
        // generation is deleted and waited for first, so the create
        // cannot collide with a terminating object.
        let secret_api: Api<Secret> = Api::namespaced(self.client.clone(), &namespace);
        let current_generation = bootstrap.runtime_descriptor.generation.clone();
        let secret_name = crate::kubevirt::bootstrap_secret_name(&kube_name, &current_generation);
        let core_secret_resource = ApiResource {
            group: String::new(),
            version: "v1".to_string(),
            api_version: "v1".to_string(),
            kind: "Secret".to_string(),
            plural: "secrets".to_string(),
        };
        // H4: a plain delete (Secrets carry no finalizers; the driver must
        // not GET a Secret to poll its disappearance).
        let secret_cleanup_api: Api<DynamicObject> =
            Api::namespaced_with(self.client.clone(), &namespace, &core_secret_resource);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            secret_cleanup_api.delete(&secret_name, &DeleteParams::default()),
        )
        .await
        {
            Ok(_) | Err(_) => {}
        }
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some(secret_name.clone()),
                namespace: Some(namespace.clone()),
                labels: Some(kubevirt_restart_labels(
                    sandbox_id,
                    &sandbox_name,
                    &object_workspace,
                    Some(&self.config.gateway_id),
                )),
                owner_references: Some(vec![crate::sandbox_runtime::sandbox_owner_reference(
                    "VirtualMachine",
                    &kube_name,
                    &vm_uid,
                    "kubevirt.io/v1",
                    false,
                )]),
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
        .map_err(KubernetesDriverError::from_kube)?;
        let recorded_boot_secret = crate::kubevirt::CompanionRecord {
            name: secret_name,
            uid: created_secret.metadata.uid.unwrap_or_default(),
        };
        // The previous generation's recorded companions: their names and
        // UIDs drive the exact-name deletes after the release patch.
        let previous_companions = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| {
                annotations
                    .get(crate::kubevirt::COMPANIONS_ANNOTATION)
                    .and_then(|value| crate::kubevirt::RecordedCompanions::from_annotation(value))
            });

        // X3: install the generation's supervisor material: the shared
        // instance re-registers on the same route, the dedicated
        // generation gets its supervisor bootstrap Secret and a released
        // Pod.
        let mut recorded_supervisor_secret = None;
        match &placement {
            SupervisorPlacement::Shared { route } => {
                self.register_kubevirt_instance(
                    route,
                    sandbox_id,
                    &sandbox_name,
                    main_process_spec,
                    bootstrap.runtime_descriptor,
                    authentication.supervisor.clone(),
                    &kube_name,
                    &vm_uid,
                )
                .await?;
            }
            SupervisorPlacement::Dedicated => {
                let supervisor_secret_uid = self
                    .install_kubevirt_supervisor_secret(
                        &namespace,
                        &names,
                        sandbox_id,
                        &supervisor_pod_uid,
                        &bootstrap,
                        &authentication,
                    )
                    .await?;
                recorded_supervisor_secret = Some(crate::kubevirt::CompanionRecord {
                    name: names.supervisor_secret.clone(),
                    uid: supervisor_secret_uid,
                });
            }
        }

        // H5: every VM patch is pinned to the UID captured at lookup —
        // the patch re-reads the VM, refuses a replacement (a new UID
        // under the same name), and carries the read resourceVersion, so
        // a concurrent modification is rejected and retried from a fresh
        // read rather than landing as a name-only write.
        let patch_strategy = |strategy: String| {
            let api = api.clone();
            let kube_name = kube_name.clone();
            let vm_uid = vm_uid.clone();
            async move {
                patch_kubevirt_vm_pinned_to_checked_uid(&api, &kube_name, &vm_uid, |_| {
                    serde_json::json!({
                        "metadata": {"annotations": {
                            crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION: null
                        }},
                        "spec": {"runStrategy": strategy}
                    })
                })
                .await
                .map(|_| ())
            }
        };
        // The release patch boots the VM and carries the generation
        // turnover: the config-disk volume points at the new
        // generation's Secret, and the companions annotation records the
        // new generation's exact names and UIDs (H4).
        let release_patch = |api: Api<DynamicObject>,
                             kube_name: String,
                             vm_uid: String,
                             volumes: Vec<serde_json::Value>,
                             companions_annotation: String| async move {
            patch_kubevirt_vm_pinned_to_checked_uid(&api, &kube_name, &vm_uid, |_| {
                serde_json::json!({
                    "metadata": {"annotations": {
                        crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION: null,
                        crate::kubevirt::COMPANIONS_ANNOTATION: companions_annotation,
                    }},
                    "spec": {
                        "template": {"spec": {"volumes": serde_json::json!(volumes)}},
                        "runStrategy": "Once"
                    }
                })
            })
            .await
            .map(|_| ())
        };
        let volumes =
            crate::kubevirt::render_volumes(&kube_name, &current_generation, &self.config.kubevirt);
        let recorded_companions = crate::kubevirt::RecordedCompanions {
            boot_secret: recorded_boot_secret,
            supervisor_secret: recorded_supervisor_secret,
        };
        let companions_annotation = recorded_companions.to_annotation();
        // Delete the previous generation's Secrets by exact name with a
        // UID precondition from the annotation (H4: no read, no list).
        // Best-effort: a 409 (the object was replaced out of band) is
        // logged and left to owner-reference garbage collection — the
        // new generation is already live.
        let delete_previous_companion_secrets =
            |client: Client,
             namespace: String,
             previous: Option<crate::kubevirt::RecordedCompanions>| async move {
                let Some(previous) = previous else {
                    return;
                };
                let secrets: Api<Secret> = Api::namespaced(client.clone(), &namespace);
                let _ = secrets
                    .delete(
                        &previous.boot_secret.name,
                        &DeleteParams::default().preconditions(Preconditions {
                            uid: Some(previous.boot_secret.uid.clone()),
                            resource_version: None,
                        }),
                    )
                    .await;
                if let Some(supervisor_secret) = previous.supervisor_secret {
                    let _ = secrets
                        .delete(
                            &supervisor_secret.name,
                            &DeleteParams::default().preconditions(Preconditions {
                                uid: Some(supervisor_secret.uid.clone()),
                                resource_version: None,
                            }),
                        )
                        .await;
                }
            };
        // H5: re-verify the fence immediately before the patch that boots
        // the guest — the check at the top of start must not be stale by
        // the time the VM can run workload code. A fence widened or
        // replaced during provisioning fails the start instead of
        // releasing the VM.
        let reverify_fence_before_release =
            |client: Client,
             namespace: String,
             sandbox_id: String,
             expected_fence: crate::kubevirt_boundary::ExpectedFence| async move {
                crate::kubevirt_boundary::verify_fence(
                    &client,
                    &namespace,
                    &sandbox_id,
                    &expected_fence,
                )
                .await
                .map(|_| ())
                .map_err(KubernetesDriverError::Precondition)
            };

        let wait_for_vmi_gone = async {
            let vmi_api = crate::kubevirt::virtual_machine_instance_api(&self.client, &namespace);
            let deadline = tokio::time::Instant::now() + VMI_TERMINATION_TIMEOUT;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(KubernetesDriverError::Message(
                        "timed out waiting for the VirtualMachineInstance to terminate before restart"
                            .to_string(),
                    ));
                }
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT.min(deadline.saturating_duration_since(now)),
                    vmi_api.get(&kube_name),
                )
                .await
                {
                    Ok(Err(KubeError::Api(err))) if err.code == 404 => return Ok(()),
                    Ok(Err(err)) => return Err(KubernetesDriverError::from_kube(err)),
                    Ok(_) | Err(_) => {}
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        };

        match plan {
            crate::kubevirt::KubeVirtStartPlan::PatchOnce => {
                // A halted VM always needs the patch, but `stop` only waits
                // for the VM's ready flag: a VMI in graceful shutdown can
                // still exist here. Wait it out before patching so the
                // controller does not reject or ignore the boot.
                wait_for_vmi_gone.await?;
                reverify_fence_before_release(
                    self.client.clone(),
                    namespace.clone(),
                    sandbox_id.to_string(),
                    expected_fence.clone(),
                )
                .await?;
                release_patch(
                    api.clone(),
                    kube_name.clone(),
                    vm_uid.clone(),
                    volumes.clone(),
                    companions_annotation.clone(),
                )
                .await?;
            }
            // AlreadyRunning returned before any side effect above.
            crate::kubevirt::KubeVirtStartPlan::AlreadyRunning => {}
            crate::kubevirt::KubeVirtStartPlan::BounceHaltedThenOnce => {
                // A completed `Once` VMI makes an `Once`->`Once` patch a
                // no-op: halt first so KubeVirt discards the dead VMI, wait
                // for it to go away, then boot a fresh one.
                patch_strategy("Halted".to_string()).await?;
                wait_for_vmi_gone.await?;
                reverify_fence_before_release(
                    self.client.clone(),
                    namespace.clone(),
                    sandbox_id.to_string(),
                    expected_fence.clone(),
                )
                .await?;
                release_patch(
                    api.clone(),
                    kube_name.clone(),
                    vm_uid.clone(),
                    volumes.clone(),
                    companions_annotation.clone(),
                )
                .await?;
            }
        }
        // The new generation is live: drop the previous generation's
        // Secrets by exact name with a UID precondition (X6: they hold
        // gateway auth bundles).
        delete_previous_companion_secrets(
            self.client.clone(),
            namespace.clone(),
            previous_companions,
        )
        .await;

        info!(
            sandbox_id,
            vm = %kube_name,
            "Patched KubeVirt VirtualMachine run strategy to start"
        );
        let component = match &placement {
            SupervisorPlacement::Shared { route } => route.clone(),
            SupervisorPlacement::Dedicated => supervisor_pod_uid,
        };
        Ok(kubernetes_runtime_identity(&namespace, &vm_uid, &component))
    }

    /// `KubeVirt` runtime mode stop: halt the VM and wait for the guest to go
    /// down (status.ready == false). The VM, bootstrap Secret and workspace
    /// PVC are retained.
    pub(super) async fn stop_kubevirt_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<(), KubernetesDriverError> {
        let namespace = self.kubevirt_sandbox_namespace(sandbox_id).await?;
        let api = crate::kubevirt::virtual_machine_api(&self.client, &namespace);
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let list = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.list(&ListParams::default().labels(&selector)),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s waiting for Kubernetes API",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
        .map_err(KubernetesDriverError::from_kube)?;
        let object = select_single_kubevirt_vm(list.items)?;
        let kube_name = object.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message("VirtualMachine has no name".to_string())
        })?;
        // Halt the VirtualMachine BEFORE releasing the supervisor (S1): the
        // stop used to delete the dedicated supervisor Pod first, and in
        // that window the watch mapped the exiting Pod (restartPolicy
        // Never -> Failed) plus the not-yet-halted VM to SupervisorFailed,
        // aborting the stop RPC. With the halt patch first, the supervisor
        // exiting — as its boundary goes away or as the explicit delete
        // lands — is observed against a Halted (or Stopping) VM and is
        // correctly treated as the expected end of a stop.
        //
        // Also clear any lingering create-in-flight annotation: a create
        // interrupted before its Once patch leaves one, and the
        // provisioning-timeout reclaim reaches this stop.
        // H5: the halt is pinned to the UID from the lookup — a VM
        // replaced under the same name is never halted by this stop.
        let checked_vm_uid = object.metadata.uid.clone().unwrap_or_default();
        patch_kubevirt_vm_pinned_to_checked_uid(&api, &kube_name, &checked_vm_uid, |_| {
            serde_json::json!({
                "metadata": {"annotations": {
                    crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION: null
                }},
                "spec": {"runStrategy": "Halted"}
            })
        })
        .await?;

        info!(
            sandbox_id,
            vm = %kube_name,
            run_strategy = "Halted",
            "Patched KubeVirt VirtualMachine run strategy"
        );

        // The stopped generation releases its supervisor, mirroring the pod
        // path's stop. A shared generation ends its sandbox instance: the
        // supervisor stops serving this sandbox's route, and the pool's
        // record is withdrawn now (not by the later async sweep) so an
        // immediate start can re-register the route for the new
        // generation. A dedicated generation's supervisor Pod is deleted
        // (cascading its bootstrap Secret), exactly as the pod path's stop
        // deletes both Pods.
        match Self::kubevirt_recorded_placement(&object)? {
            SupervisorPlacement::Shared { route } => {
                if let Some(shared) = &self.shared_supervisor {
                    shared.supervision().withdraw(&route);
                }
            }
            SupervisorPlacement::Dedicated => {
                self.delete_sandbox_runtime_supervisor_pod(sandbox_id, &namespace)
                    .await?;
            }
        }

        let deadline = tokio::time::Instant::now() + VMI_TERMINATION_TIMEOUT;
        let mut poll_interval = Duration::from_millis(500);
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(KubernetesDriverError::Message(
                    "timed out after 120s waiting for KubeVirt sandbox to stop".to_string(),
                ));
            }
            let object = tokio::time::timeout(
                KUBE_API_TIMEOUT.min(deadline.saturating_duration_since(now)),
                api.get(&kube_name),
            )
            .await
            .map_err(|_| {
                KubernetesDriverError::Message("timed out checking VirtualMachine stop".to_string())
            })?
            .map_err(KubernetesDriverError::from_kube)?;
            let ready = object
                .data
                .get("status")
                .and_then(|status| status.get("ready"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !ready {
                return Ok(());
            }
            tokio::time::sleep(poll_interval).await;
            poll_interval = (poll_interval * 2).min(Duration::from_secs(5));
        }
    }

    /// `KubeVirt` runtime mode delete: remove the VM (which cascades the VMI
    /// and virt-launcher pod), then the bootstrap Secret, workspace PVC and
    /// proxy-pod companions.
    pub(super) async fn delete_kubevirt_sandbox(&self, sandbox_id: &str) -> Result<bool, String> {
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
        // Exactly one VM may match the sandbox's selector; more than one is
        // an ambiguous identity this delete must not guess between.
        let object = match select_single_kubevirt_vm(list.items) {
            Ok(object) => object,
            Err(KubernetesDriverError::NotFound) => {
                debug!(sandbox_id = %sandbox_id, "VirtualMachine not found (already deleted)");
                // H4: with the VM gone, every owner-referenced companion is
                // removed by Kubernetes garbage collection (the bootstrap
                // Secret included — it cannot leak, the cascade removes
                // it). The driver no longer searches by label: the only
                // derivable name without the VM is the egress fence (it
                // comes from the sandbox ID), which is deleted by exact
                // name as a best effort.
                let fence_api: Api<DynamicObject> = Api::namespaced_with(
                    self.client.clone(),
                    &namespace,
                    &crate::kubevirt_boundary::fence_api_resource(),
                );
                let _ = fence_api
                    .delete(
                        &crate::kubevirt_boundary::fence_name(sandbox_id),
                        &DeleteParams::default(),
                    )
                    .await;
                return Ok(false);
            }
            Err(error) => return Err(error.to_string()),
        };
        let kube_name = object
            .metadata
            .name
            .clone()
            .ok_or("VirtualMachine has no name")?;
        // W4: withdraw the shared-supervisor instance before the VM goes,
        // so the supervisor stops serving this sandbox's boundary route
        // (the route was persisted on the VM at create). A dedicated
        // generation's supervisor Pod, Service, control policy, and
        // bootstrap Secrets are owned by the VM and cascade with it.
        if let Ok(SupervisorPlacement::Shared { route }) =
            Self::kubevirt_recorded_placement(&object)
        {
            if let Some(shared) = &self.shared_supervisor {
                shared.supervision().withdraw(&route);
            } else {
                warn!(
                    route,
                    "shared supervisor is not configured; its sandbox instance cannot be withdrawn"
                );
            }
        }
        let checked_vm_uid = object.metadata.uid.clone().unwrap_or_default();
        let preconditions = Preconditions {
            uid: Some(checked_vm_uid.clone()),
            resource_version: None,
        };

        info!(sandbox_id = %sandbox_id, vm = %kube_name, "Deleting KubeVirt VirtualMachine sandbox");
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.delete(
                &kube_name,
                &DeleteParams::default().preconditions(preconditions),
            ),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(KubeError::Api(err))) if err.code == 404 => {
                return Ok(false);
            }
            Ok(Err(err)) => return Err(err.to_string()),
            Err(_elapsed) => {
                return Err(format!(
                    "timed out after {}s deleting VirtualMachine",
                    KUBE_API_TIMEOUT.as_secs()
                ));
            }
        }

        // Explicit cleanup of the companion resources (labelled and deleted
        // by name; GC usually wins through the VM owner references). No
        // wait for the VM to be gone first (user decision): the
        // namespace-wide launcher isolation floor keeps the pod fenced
        // after the per-sandbox fence goes, and the owner references
        // cascade the companions once the VM is actually removed.
        //
        // H5: each companion delete is pinned to the object that was read
        // — the object's ownerReference UID must be the checked VM, and
        // the delete carries the read UID as a precondition, so a
        // replaced or foreign-owned object under a derived name is
        // skipped, never deleted.
        //
        // H4: the bootstrap Secret is never read — its exact name and UID
        // come from the companions annotation recorded on the VM, so the
        // delete needs no get and no list. A missing annotation (a
        // pre-annotation VM) relies on the owner-reference cascade.
        let secret_api: Api<Secret> = Api::namespaced(self.client.clone(), &namespace);
        if let Some(recorded) = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(crate::kubevirt::COMPANIONS_ANNOTATION))
            .and_then(|value| crate::kubevirt::RecordedCompanions::from_annotation(value))
        {
            let _ = secret_api
                .delete(
                    &recorded.boot_secret.name,
                    &DeleteParams::default().preconditions(Preconditions {
                        uid: Some(recorded.boot_secret.uid.clone()),
                        resource_version: None,
                    }),
                )
                .await;
            if let Some(supervisor_secret) = recorded.supervisor_secret {
                let _ = secret_api
                    .delete(
                        &supervisor_secret.name,
                        &DeleteParams::default().preconditions(Preconditions {
                            uid: Some(supervisor_secret.uid.clone()),
                            resource_version: None,
                        }),
                    )
                    .await;
            }
        } else {
            debug!(
                sandbox_id = %sandbox_id,
                "no recorded companions on the VM; relying on owner-reference garbage collection for the Secrets"
            );
        }
        if self.config.kubevirt.workspace_pvc {
            let pvc_api: Api<PersistentVolumeClaim> =
                Api::namespaced(self.client.clone(), &namespace);
            if let Ok(Some(pvc)) = pvc_api
                .get_opt(&crate::kubevirt::workspace_pvc_name(&kube_name))
                .await
            {
                if owner_reference_matches(&pvc.metadata.owner_references, &checked_vm_uid) {
                    let _ = pvc_api
                        .delete(
                            &crate::kubevirt::workspace_pvc_name(&kube_name),
                            &DeleteParams::default().preconditions(Preconditions {
                                uid: pvc.metadata.uid,
                                resource_version: None,
                            }),
                        )
                        .await;
                } else {
                    warn!(
                        sandbox_id = %sandbox_id,
                        "workspace PVC is not owned by this sandbox's VirtualMachine; skipping its deletion"
                    );
                }
            }
        }
        // W8: delete the egress fence in the normal path too — its name
        // derives from the sandbox ID, so the name-based companion cleanup
        // above misses it. H5: the fence is read first and its UID is a
        // delete precondition (a replaced fence under the same name is
        // not deleted).
        let fence_api: Api<DynamicObject> = Api::namespaced_with(
            self.client.clone(),
            &namespace,
            &crate::kubevirt_boundary::fence_api_resource(),
        );
        if let Ok(Some(fence)) = fence_api
            .get_opt(&crate::kubevirt_boundary::fence_name(sandbox_id))
            .await
        {
            if owner_reference_matches(&fence.metadata.owner_references, &checked_vm_uid) {
                let _ = fence_api
                    .delete(
                        &crate::kubevirt_boundary::fence_name(sandbox_id),
                        &DeleteParams::default().preconditions(Preconditions {
                            uid: fence.metadata.uid,
                            resource_version: None,
                        }),
                    )
                    .await;
            } else {
                warn!(
                    sandbox_id = %sandbox_id,
                    "egress fence is not owned by this sandbox's VirtualMachine; skipping its deletion"
                );
            }
        }
        Ok(true)
    }

    /// `KubeVirt` runtime mode watch: label-selected watchers for
    /// `VirtualMachine` and `VirtualMachineInstance` objects. The `KubeVirt`
    /// controller updates `VM.status` as the VMI progresses; the VMI stream
    /// additionally supplies the VMI phase, which distinguishes a failed or
    /// completed guest from one that has not booted yet (both show
    /// `printableStatus: Stopped`). The gateway still composes public
    /// readiness from the supervisor session.
    #[allow(clippy::unused_async)]
    #[allow(
        clippy::unused_async,
        reason = "the stream setup itself is synchronous; the watcher tasks await inside their spawned closures"
    )]
    pub(super) async fn watch_sandboxes_kubevirt(&self) -> Result<WatchStream, String> {
        // Shared mode watches the sandbox namespace; managed mode watches
        // cluster-wide (the VMs live in per-workspace namespaces).
        let (vm_api, instance_api) = match self.config.workspace_mode {
            WorkspaceMode::Shared => {
                let namespace = crate::kubevirt::kubevirt_namespace(&self.config)?;
                (
                    crate::kubevirt::virtual_machine_api(&self.watch_client.clone(), &namespace),
                    crate::kubevirt::virtual_machine_instance_api(
                        &self.watch_client.clone(),
                        &namespace,
                    ),
                )
            }
            WorkspaceMode::Managed | WorkspaceMode::Operator => (
                Api::all_with(
                    self.watch_client.clone(),
                    &crate::kubevirt::virtual_machine_api_resource(),
                ),
                Api::all_with(
                    self.watch_client.clone(),
                    &crate::kubevirt::virtual_machine_instance_api_resource(),
                ),
            ),
        };
        // Shared mode has one namespace; managed mode resolves each
        // object's own namespace at the emit sites below.
        let namespace = match self.config.workspace_mode {
            WorkspaceMode::Shared => crate::kubevirt::kubevirt_namespace(&self.config)?,
            WorkspaceMode::Managed | WorkspaceMode::Operator => String::new(),
        };
        let selector = openshell_sandbox_label_selector();
        let watcher_config = watcher::Config::default().labels(&selector);
        let mut vm_stream = recovering_watcher_stream(
            watcher::watcher(vm_api, watcher_config.clone()),
            "kubevirt-virtualmachine",
        )
        .boxed();
        let mut instance_stream = recovering_watcher_stream(
            watcher::watcher(instance_api, watcher_config),
            "kubevirt-virtualmachineinstance",
        )
        .boxed();
        let (tx, rx) = mpsc::channel(256);
        let watch_client = self.watch_client.clone();

        let reconcile_client = watch_client.clone();
        let reconcile_namespace = namespace.clone();
        // Built before the spawn: the cluster-wide (managed) or
        // namespaced (shared) VM list the reconcile tick groups by
        // namespace.
        let reconcile_list_api =
            crate::kubevirt::kubevirt_list_api(&reconcile_client, &self.config).ok();
        let reconcile_config = KubeVirtReconcileConfig {
            gateway_id: self.config.gateway_id.clone(),
            boundary_port: self.config.sandbox_runtime.boundary_port,
            shared_supervisor: self
                .shared_supervisor
                .as_ref()
                .map(|shared| shared.config().clone()),
        };
        let mut reconcile_tick = tokio::time::interval(FENCE_RECONCILE_INTERVAL);
        // R3: a guest whose generation ended terminally keeps executing
        // unsupervised (fenced, but burning CPU and writing the workspace
        // PVC) while the user sees Error — the watch halts the VM
        // (runStrategy Halted, a trusted control-plane action) when a
        // sandbox reaches SupervisorFailed (which covers the
        // reset-detection path).
        tokio::spawn(async move {
            async fn emit(
                vm: DynamicObject,
                namespace: &str,
                vmi_phases: &std::collections::HashMap<String, (Option<String>, Option<i64>)>,
                client: &Client,
                tx: &mpsc::Sender<Result<WatchSandboxesEvent, KubernetesDriverError>>,
            ) -> bool {
                let Some(kube_name) = vm.metadata.name.clone() else {
                    return true;
                };
                let vmi_state = vmi_phases.get(&kube_name).cloned().unwrap_or((None, None));
                // Enrich the snapshot with the dedicated supervisor Pod's
                // health (M2) and the fence-restored marker (M1).
                let supervisor_failure = kubevirt_supervisor_failure(client, namespace, &vm).await;
                let fence_restored = vm
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(FENCE_RESTORED_ANNOTATION))
                    .cloned();
                let Ok((_, sandbox)) = crate::kubevirt::sandbox_from_vm_object_with_runtime(
                    namespace,
                    vm.clone(),
                    vmi_state.0.as_deref(),
                    supervisor_failure.as_deref(),
                    fence_restored.as_deref(),
                    vmi_state.1,
                ) else {
                    return true;
                };
                // R3: halt the VM when a generation ended while the
                // guest keeps running (SupervisorFailed with a live VMI —
                // the P1/P2 reset-detection outcome). Already-halted
                // VMs and terminal VM failures (the guest is dead) are
                // skipped.
                if supervisor_failure.is_some() {
                    let halted = vm
                        .data
                        .get("spec")
                        .and_then(|spec| spec.get("runStrategy"))
                        .and_then(serde_json::Value::as_str)
                        == Some("Halted");
                    let vmi_running = matches!(vmi_state.0.as_deref(), Some("Running"));
                    if !halted && vmi_running {
                        // H5: the auto-halt is pinned to the watched VM's
                        // UID — a replaced VM is never halted by this
                        // watch loop.
                        let checked_vm_uid = vm.metadata.uid.clone().unwrap_or_default();
                        let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
                        let halt = patch_kubevirt_vm_pinned_to_checked_uid(
                            &vm_api,
                            &kube_name,
                            &checked_vm_uid,
                            |_| {
                                serde_json::json!({
                                    "spec": {"runStrategy": "Halted"}
                                })
                            },
                        )
                        .await;
                        match halt {
                            Ok(_) => {
                                warn!(
                                    sandbox = %kube_name,
                                    "halted VM after terminal generation end (R3)"
                                );
                            }
                            Err(error) => {
                                warn!(
                                    sandbox = %kube_name,
                                    %error,
                                    "could not halt VM after terminal generation end (R3)"
                                );
                            }
                        }
                    }
                }
                let event = WatchSandboxesEvent {
                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                        WatchSandboxesSandboxEvent {
                            sandbox: Some(sandbox),
                        },
                    )),
                };
                tx.send(Ok(event)).await.is_ok()
            }

            // VM name -> current VMI phase, maintained by the instance
            // stream.
            let mut vmi_phases: std::collections::HashMap<String, (Option<String>, Option<i64>)> =
                std::collections::HashMap::new();

            loop {
                tokio::select! {
                    event = vm_stream.next() => match event {
                        Some(Event::Apply(obj) | Event::InitApply(obj)) => {
                            let object_namespace = obj
                                .metadata
                                .namespace
                                .clone()
                                .unwrap_or_else(|| namespace.clone());
                            if !emit(obj, &object_namespace, &vmi_phases, &watch_client, &tx).await {
                                break;
                            }
                        }
                        Some(Event::Delete(obj)) => {
                            if is_openshell_managed(&obj)
                                && let Ok(sandbox_id) = sandbox_id_from_object(&obj)
                            {
                                let event = WatchSandboxesEvent {
                                    payload: Some(watch_sandboxes_event::Payload::Deleted(
                                        WatchSandboxesDeletedEvent { sandbox_id },
                                    )),
                                };
                                if tx.send(Ok(event)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Event::Init | Event::InitDone) => {}
                        None => {
                            let _ = tx
                                .send(Err(KubernetesDriverError::Message(
                                    "VirtualMachine watcher stream ended unexpectedly".to_string(),
                                )))
                                .await;
                            break;
                        }
                    },
                    vmi_event = instance_stream.next() => {
                        let is_delete = matches!(vmi_event, Some(Event::Delete(_)));
                        match vmi_event {
                            Some(Event::Apply(obj) | Event::InitApply(obj) | Event::Delete(obj)) => {
                            if let Some(name) = obj.metadata.name.clone() {
                                if is_delete {
                                    vmi_phases.remove(&name);
                                } else {
                                    let state = (
                                        obj.data
                                            .get("status")
                                            .and_then(|status| status.get("phase"))
                                            .and_then(serde_json::Value::as_str)
                                            .map(str::to_string),
                                        crate::kubevirt::vmi_not_ready_since_ms(&obj),
                                    );
                                    vmi_phases.insert(name, state);
                                }
                            }
                            // Re-emit the paired VM snapshot with the new
                            // phase so terminal VMI states surface promptly.
                            // This re-GETs the VM inside the select loop for
                            // every VMI event — a plain GET per phase change,
                            // not a watch join. A shared snapshot cache is the
                            // follow-up if VMI churn ever matters.
                            if let Some(name) = obj.metadata.name.clone() {
                                let vm_api = crate::kubevirt::virtual_machine_api(
                                    &watch_client,
                                    &obj
                                        .metadata
                                        .namespace
                                        .clone()
                                        .unwrap_or_else(|| namespace.clone()),
                                );
                                if let Ok(vm) =
                                    tokio::time::timeout(KUBE_API_TIMEOUT, vm_api.get(&name)).await
                                    && let Ok(vm) = vm
                                    && let vm_namespace = vm
                                        .metadata
                                        .namespace
                                        .clone()
                                        .unwrap_or_else(|| namespace.clone())
                                        && !emit(vm, &vm_namespace, &vmi_phases, &watch_client, &tx)
                                            .await
                                {
                                    break;
                                }
                            }
                            }
                            Some(Event::Init | Event::InitDone) => {}
                            None => {
                                let _ = tx
                                    .send(Err(KubernetesDriverError::Message(
                                        "VirtualMachineInstance watcher stream ended unexpectedly"
                                            .to_string(),
                                    )))
                                    .await;
                                break;
                            }
                        }
                    }
                    // M1: verify every running sandbox's fence on an
                    // interval and re-fence drift, so a fence deleted or
                    // widened under a Ready sandbox is contained by the
                    // namespace-wide default-deny and restored within one
                    // interval.
                    _ = reconcile_tick.tick() => {
                        // H1: restore a deleted isolation floor within one
                        // interval, then reconcile the per-sandbox fences.
                        // Managed mode reconciles every namespace that
                        // holds a sandbox VM (the cluster-wide list
                        // groups them); shared mode reconciles the one
                        // sandbox namespace.
                        let reconcile_namespaces: Vec<String> = match &reconcile_list_api {
                            Some(api) => {
                                match api.list(&ListParams::default().labels(&selector)).await {
                                    Ok(list) => {
                                        let mut namespaces: Vec<String> = list
                                            .items
                                            .iter()
                                            .filter_map(|object| {
                                                object.metadata.namespace.clone()
                                            })
                                            .collect();
                                        namespaces.sort();
                                        namespaces.dedup();
                                        namespaces
                                    }
                                    Err(_) => vec![reconcile_namespace.clone()],
                                }
                            }
                            None => vec![reconcile_namespace.clone()],
                        };
                        for reconcile_namespace in reconcile_namespaces {
                            if let Err(error) = ensure_kubevirt_launcher_isolation_with(
                                &reconcile_client,
                                &reconcile_namespace,
                            )
                            .await
                            {
                                warn!(
                                    %error,
                                    "KubeVirt reconciler could not ensure the launcher isolation floor"
                                );
                            }
                            let _ = reconcile_kubevirt_fences(
                                &reconcile_client,
                                &reconcile_namespace,
                                &reconcile_config,
                            )
                            .await;
                            // M6 (option A): digest-pin the guest image once
                            // the launcher has pulled it.
                            reconcile_kubevirt_image_pins(&reconcile_client, &reconcile_namespace)
                                .await;
                        }
                        // M2: re-emit every sandbox's snapshot so a
                        // dedicated supervisor Pod deleted under a quiet
                        // Ready sandbox surfaces as Error within one
                        // interval (nothing else fires a VM event for a
                        // Pod deletion). The list is cluster-wide in
                        // managed mode and each VM's own namespace is
                        // used for the emit.
                        let vm_api = reconcile_list_api
                            .clone()
                            .unwrap_or_else(|| {
                                crate::kubevirt::virtual_machine_api(
                                    &reconcile_client,
                                    &reconcile_namespace,
                                )
                            });
                        let selector = openshell_sandbox_label_selector();
                        if let Ok(list) = vm_api
                            .list(&ListParams::default().labels(&selector))
                            .await
                        {
                            for vm in list.items {
                                let vm_namespace = vm
                                    .metadata
                                    .namespace
                                    .clone()
                                    .unwrap_or_else(|| reconcile_namespace.clone());
                                if !emit(
                                    vm,
                                    &vm_namespace,
                                    &vmi_phases,
                                    &watch_client,
                                    &tx,

                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                    }
                    () = tx.closed() => break,
                }
            }
        });

        Ok(Box::pin(ReceiverStream::new(rx)))
    }
}
