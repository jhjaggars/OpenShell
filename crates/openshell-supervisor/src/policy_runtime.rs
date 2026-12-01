// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Composition of optional policy backends for the supervisor binary.

use miette::Result;
use openshell_core::proto::SandboxPolicy;
use openshell_policy_runtime_interface::PolicyEngine;
use openshell_supervisor_network::opa::OpaEngine;
use std::sync::Arc;

pub fn from_proto(policy: &SandboxPolicy) -> Result<PolicyEngine> {
    if policy.is_cedar() {
        #[cfg(feature = "experimental")]
        return Ok(
            Arc::new(openshell_policy_cedar_runtime::CedarOnlyEngine::from_proto(
                policy,
            )?)
            .into(),
        );
        #[cfg(not(feature = "experimental"))]
        return Err(miette::miette!(
            "Cedar policy support is not enabled in this supervisor build"
        ));
    }
    Ok(Arc::new(OpaEngine::from_proto(policy)?).into())
}

/// Build the policy engine for an untrusted (root-workload) guest.
///
/// Per-binary selectors are not operative there: the workload owns the guest
/// and whatever executable identity the boundary reports, so a rule scoped to
/// a binary would deny every connection it claims to allow. The supervisor
/// rejects policies that author such selectors instead of ignoring them, so
/// the engine is built with `require_binary_identity = false` and every rule
/// stays endpoint/L7 scoped.
pub fn from_proto_untrusted_guest(policy: &SandboxPolicy) -> Result<PolicyEngine> {
    if policy.is_cedar() {
        return Err(miette::miette!(
            "Cedar policies are not supported for untrusted (root-workload) guests"
        ));
    }
    Ok(Arc::new(OpaEngine::from_proto_with_pid_and_binary_identity(
        policy, 0, false,
    )?)
    .into())
}
