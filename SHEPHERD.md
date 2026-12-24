# PR shepherd state — 2026-12-21 (pass 1)

Upstream: ai-openshell/openshell. User fork: jhjaggars/OpenShell (origin).

## PR 6887 — fix(network): forward WebSocket marker text (READY FOR REVIEW)
- https://github.com/ai-openshell/openshell/pull/6887, opened 2026-12-23
  from new fork branch fix/websocket-marker-forwarding (worktree
  ~/.worktrees/OpenShell/fix-websocket-marker-forwarding). One commit
  47929ee8f on main b6052a176. Keyed on an explicit credential_rewrite
  flag (NOT on resolver absence): rewriting-off forwards marker text;
  rewriting-on revoked/detached keeps closing as on main. Binary-frame
  denial untouched. Renamed denial message states the truth now.
  Tests: 2039 passed; fail-before proofs at both sites on main.
- Issue #6886 (the WebSocket marker bug) filed 2026-12-23; PR closes it.
  Acceptance gate FAILS until a maintainer labels #6886 state:accepted.
- RULE: any reply or code change goes through coordinator-2 first.

## PR 6516 — fix(network): forward reserved body markers
- READY FOR REVIEW since 2026-12-21 (user approved via decision set t0fa95fdc65).
- 2026-12-22: reviewer gmenher's asks (3 tests + stale comment) answered in
  commit c801f5a41, pushed as a NORMAL fast-forward on top of 4fbd0b9df.
  RULES from coordinator: no rebase and no force-push for this PR without
  explicit OK (it merges cleanly; history must stay reviewer-visible);
  do not request GPG unlock on my own — the coordinator times it.
- Reviewer reply posted 2026-12-23 (comment 7996810139 + inline reply);
  gmenher APPROVED 0ff2df8fc at 16:07; tidy commit 2d1ff6bb1 pushed
  2026-12-23 (review-driven tests/nits; no behavior change) with the
  approved description (links #6886 for the WebSocket gap). Approval is
  now stale after the push — needs maintainer re-approval to merge.
- CI: DCO/Issue Acceptance/Frozen Paths pass; Branch Checks/Helm Lint
  await maintainer approval (structural for fork PRs).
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
- Branch `kubevirt-compute-driver`, base `main`. KEPT per user decision
  (set t0fa95fdc65); fixed 2026-12-21.
- Rebased all 30 commits (2 merge commits flattened → 29 + 1 repair commit)
  onto main `cc422a58b` (was 128 behind, CONFLICTING). Head now `d47362f8d`.
- DCO: Signed-off-by added to all commits (the 4 named + 1 merge-carried);
  DCO check now passes.
- Rebase repair commit `d47362f8d` details: six crates the branch never
  touches taken verbatim from main (dropping untrusted-guest debris);
  driver adapted to main's evolved APIs (NetworkBroker protected_ports,
  BoundaryConfig.protected_ports, SupervisorAuthBundle.metrics,
  SharedSupervisorConfig fields, coordinator launch() split,
  owner-reference kind param); Box::pin on KubeVirt start future;
  descriptor_matches_config skips boundary_id when config pins none
  (ported from #6464's fix — #5715 had this test latently failing because
  fork CI never ran Branch Checks).
- Local gates: workspace check/clippy/fmt clean, cargo test --workspace
  11285 passed, mise run helm:test passed. NOTE: an intermittent rustc
  1.95 ICE (incremental fingerprints, correlation_dispatch_tests) —
  CARGO_INCREMENTAL=0 works around it; not a code issue.
- Still a draft per instruction. Base is MAIN: as the pre-profiles
  fallback it must merge against main if Drew's #6437 stalls; #6464
  tracks the profiles API. Fork CI: Branch Checks/Helm Lint await
  maintainer approval (structural).
- If maintaining both long-term: shared fixes should flow #5715 → #6464.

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
