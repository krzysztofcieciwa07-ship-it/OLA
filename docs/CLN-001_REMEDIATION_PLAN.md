# CLN-001 Remediation Plan

## Objective
Clean and simplify the existing OLA repository without creating a second system, adding product functionality, or weakening existing behavior.

Baseline: `main` at `92f2b0d2696583e6a7a75ce44c5fc5296d24e695`.
Working branch: `cleanup/cln-001-safe-20261126`.

## Safety rules
- No deletion before HEAD, PR/history, reachability, unique code/files/tests, security/evidence, migrations, CI/workflow, operations/deployment and docs checks.
- `UNKNOWN`/insufficient evidence means retain and annotate.
- SALVAGE only narrowly scoped fixes that belong to the existing product.
- No product expansion through cleanup.
- New regression means NO-GO and rollback.
- Identical tips prove identical Git content, not absence of external references.
- Reachability and semantic supersession are separate gates.
- Plan, Execution Map and Retention Registry must be updated consistently before a final destructive disposition.

## Phase A — Branch reduction
### Completed risk qualification
`DELETE-VERIFIED` groups:
1. obsolete `cleanup/cln-001-safe` baseline branch;
2. agent-runtime minimal duplicate group `c87cb3c8...`;
3. final-production-gate duplicate pair `9990e9f...`;
4. staging/integration duplicate pair `6dff9c43...`;
5. runtime-attestation/integration duplicate group `8e56b33...`;
6. source-binding/PR170 duplicate pair `3f39ff8c...`.

### `62044a46...` release-gate path-binding pair
Branches:
- `fix/release-gate-workflow-path-binding-20261118`
- `verify/release-gate-path-binding-final-20261118`

Status: `SALVAGE-FIRST / SECURITY-HOLD`.

Evidence: the branch contains exact PR/head/base binding, canonical workflow-path filtering and focused regression tests absent from the current baseline. No branch deletion before minimal salvage, tests and a re-run of the delete gate.

### `ded7a5f7...` exact-source attestation pair
Branches:
- `fix/supply-chain-exact-source-attestation-20261118`
- `verify/supply-chain-exact-source-attestation-20261118`

Status: `SALVAGE-INTEGRATED / CI-VERIFICATION-PENDING / SECURITY-HOLD`.

Implemented on the cleanup branch:
- fail-closed exact-source SLSA verifier;
- negative tests for wrong source, digest, repository, workflow path/ref/trigger, missing identity and ambiguous subjects;
- exact-source image build and OCI revision assertion;
- stored and revalidated image/SBOM digests;
- separate main-push-only `attest-main` job;
- attestation write and OIDC permissions removed from `security-image` and isolated in `attest-main`;
- independent GitHub attestation verification followed by the local fail-closed verifier.

Local isolated contract run: 11 tests passed. This is not yet a full-repository or GitHub Actions proof.

Remaining blockers:
1. validate workflow YAML and Actions execution on the cleanup branch;
2. run existing supply-chain, Gitleaks and release-source regression tests;
3. obtain a real/sanitized `gh attestation verify --format json` compatibility fixture;
4. verify main-push attestation end to end on an immutable candidate SHA;
5. synchronize Execution Map and Retention Registry;
6. retain both source branches until the complete delete gate is rerun.

## Mandatory high-risk analysis checklist
Before any final disposition: exact refs; PR/history; ancestry; unique code/tests; security/provenance; migrations; CI/deployment; worst case; explicit unknowns; and post-write verification.

Tool/read failure is not positive evidence. An affected destructive decision remains blocked while unrelated read-only work may continue.

## Phase B — SALVAGE-FIRST
Current hold set:
- release-gate path-binding pair `62044a46...`;
- exact-source attestation pair `ded7a5f7...` pending CI proof;
- crypto-monitor group;
- PR #99 Human Gate fix separated from Studio/UI material;
- PR #90 Events/Webhooks;
- PR #88 Verified Console;
- PR #86 Public CVE intelligence;
- PR #61 TRACEFORGE;
- PR #37 Decision Fabric/Jev.

## Phase C — Security/evidence reconciliation
Classify each item as `ALREADY-IN-MAIN`, `MISSING-FIX`, `OBSOLETE`, or `SECURITY-HOLD`.

## Phase D — CI/workflow cleanup
Map workflow -> required check -> evidence -> ruleset/deployment dependency; consolidate/delete only after dependency proof.

## Phase E — Files/docs
Classify `USED`, `DEAD`, `GENERATED`, `DUPLICATE`, `UNKNOWN`; delete only proven dead/generated artifacts.

## Phase F — Regression/closure
Run relevant tests/build/security/evidence gates after mutating cleanup batches. Final merge requires no new failure, no lost required behavior and no weaker security/evidence posture.

## Current ordered queue
1. Validate the integrated `ded7a5f7...` salvage in CI and against real attestation payload shape.
2. Synchronize Execution Map and Retention Registry for `ded7a5f7...`.
3. Implement and validate minimal `62044a46...` salvage.
4. Continue remaining identical-tip discovery.
5. Human Gate reconciliation and automated contract tests.
6. Full security/evidence reconciliation.
7. Candidate freeze, full regression, rollback proof and GO/NO-GO Evidence Pack.
