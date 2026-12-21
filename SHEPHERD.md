# PR shepherd state — 2026-12-21 (pass 1)

Upstream: ai-openshell/openshell. User fork: jhjaggars/OpenShell (origin).

## PR 6516 — fix(network): forward reserved body markers
- READY FOR REVIEW since 2026-12-21 (user approved via decision set t0fa95fdc65).
- Branch `fix/5832-forward-reserved-markers`, base `main`.
- 2026-12-21: rebased the 2 commits onto main `cc422a58b` (was 67 behind,
  no conflicts), force-pushed with lease. Head now `4fbd0b9df`.
- Local gates before push: `cargo test -p openshell-supervisor-network`
  (2026 passed), clippy clean, `cargo check -p conformance --tests` clean.
- CI after push: DCO, Frozen Paths, PR Issue Acceptance pass; Branch Checks
  and Helm Lint are stuck on "awaits maintainer approval" — structural for
  fork PRs, not fixable from here. E2E not applied (no label).
- Next: ask user to mark ready for review (decision filed this pass).
- Linked issue #5832 (accepted). No review comments.

## PR 6464 — feat(driver-kubernetes): kubevirt on named runtime profiles (draft)
- Branch `kubevirt-runtime-profile`, base `feat/k8s-scheduler-runtimes/drew` (PR #6437, Drew).
- 2026-12-21: rebased the 8 commits onto Drew's new head `1b21b4e37`
  ("make runtime profiles authoritative..."). GitHub had reported CONFLICTING.
- Conflict resolution (driver.rs, lib.rs): kept the branch's
  `SandboxRuntimeSelection`/`resolve_sandbox_runtime` dispatch but adopted
  Drew's new semantics — pod profile name is always present
  (`DEFAULT_RUNTIME_NAME` for the implicit pod path), the
  `resolve_pod_runtime_selection` wrapper returns `(&str, &str)` so warm-pool
  records stamp/match real profile names, and Drew's expanded
  runtime_class_name conflict check (platform + driver_config) applies.
  Folded a rustfmt/clippy fixup into the final lint commit. Head `a962b4f60`.
- Local gates: workspace `cargo check --all-targets` clean, driver-kubernetes
  tests 549 pass, server schema tests pass, clippy clean, fmt clean,
  `mise run helm:test` pass.
- Now mergeable against Drew's branch (merge_state: unstable).
- PR Issue Acceptance check FAILS structurally: GitHub registers no
  `closingIssuesReferences` when a PR's base is a non-default branch, so the
  accepted issue #5714 isn't seen. Resolves when the PR is retargeted to
  main after #6437 lands. Do not chase this per-pass.
- Updated PR body's stale base-head note (f10fca7ee8 -> 1b21b4e37).
- Supersedes #5715 once #6437 lands (per its own description).

## PR 5715 — feat(driver-kubernetes): KubeVirt runtime mode
- Branch `kubevirt-compute-driver`, base `main`. Superseded by #6464 (per #6464's
  description), but the user chose to KEEP and FIX it (decision set t0fa95fdc65).
- DO NOT change it yet: coordinator will send details once the user confirms
  one more thing. Expected work once cleared: DCO signoff rewrite on
  823201231, 9262eebfe, 6629c8b34, 81af359e3, and a rebase (target TBD —
  main or Drew's branch, ask/wait for coordinator's details).

## Drew's API (PR #6437)
- `feat/k8s-scheduler-runtimes/drew`, open, non-draft, itself CONFLICTING
  with main as of 2026-12-21 — Drew's to fix, not ours. Last push Dec 14.
- Watch: new commits on that branch require re-checking #6464 against them.

## Notes
- User's existing worktrees hold `kubevirt-runtime-profile` and
  `kubevirt-compute-driver` checked out; used local alias branches
  (`shepherd/kubevirt-runtime-profile`) and pushed to the remote names.
- Fork PR CI: NVIDIA-runner workflows (Branch Checks, Helm Lint) always
  await maintainer approval; only DCO/Frozen Paths/Issue Acceptance run.
