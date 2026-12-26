# OLA consolidation audit — 2026-12-20

## Scope and confidence

This snapshot consolidates the canonical OLA repository, its current release evidence, the active high-impact PRs, and the linked staging database/deployment state. It also records the wider account inventory. It is an evidence report, not a release authorization.

Repository: `krzysztofcieciwa07-ship-it/OLA`  
Audited source anchor: `c2184053e0a4ef09ad4e83335065a37e0cc5d894` (merge commit for PR #442)  
Default branch: `main`

The connected GitHub context exposes 40 repositories under `krzys167-crypto`, plus two confirmed repositories under `krzysztofcieciwa07-ship-it` (`OLA` and `quantum-ai-chatbot`): at least 42 identified repositories across two owner identities. Repository-scoped searches returned 152 open PRs at the time of this update: 77 across the 40-repository `krzys167-crypto` inventory, and 75 across the second namespace (74 in canonical `krzysztofcieciwa07-ship-it/OLA`, including this documentation PR #443, plus one in `quantum-ai-chatbot`). The 40-repository inventory includes `krzys167-crypto/OLA`, which is explicitly a fork and has 10 open PRs of its own. These counts describe the repositories identified through the connected context; they are not a claim that every possible organization or collaborator repository was enumerated. OLA branch inventory spans multiple pages and contains many legacy, integration, security, revert, and experimental branch lines. No bulk branch deletion or PR merging was performed.

## Mainline change and evidence

PR #442, “Fail closed on incomplete runtime evidence bundles”, was merged at `c2184053e0a4ef09ad4e83335065a37e0cc5d894`. It adds a runtime evidence manifest with SHA-256 hashes, distinguishes optional OpenAI credential skips from missing required artifacts, and fails closed on missing required evidence.

PR #442 had one APPROVED review, submitted by the repository owner account itself. This is not an independent review and must not be treated as one. GitHub's branch/commit metadata also reports the merge commit as unsigned (`verified=false`, reason `unsigned`). The successful CI runs do not repair that provenance/signature gap.

GitHub Actions on the merge commit reported successful runs for the E2E gate, local staging rehearsal, supply-chain evidence gate, Python CI, production gate contract, PostgreSQL paid-order contract, runtime stress, provenance mutation, CodeQL, and related project gates.

### Exact runtime artifact

E2E workflow run: `50671059808`  
Artifact: `ola-runtime-e2e-c2184053e0a4ef09ad4e83335065a37e0cc5d894`  
Artifact SHA-256: `19f53d2c60d3557c3ddd1c2c84a33cdb778e0911d8bacd88cae6a485a28bf621`

The artifact contains `docker-inspect.json`, `docker-runtime.log`, `business-invoice-proof.json`, `runtime-evidence-manifest.json`, and `provenance.txt`.

Observed:
- The image was built and run from the exact merge SHA.
- The application returned HTTP 200 for `/health`, `/audit`, and `/business-invoice-run`.
- The controlled invoice verifier independently recomputed net 1000, VAT 210, gross 1210 and returned `VERIFIED`.
- The invoice proof explicitly says `execution_boundary=in_process`, does not establish isolated agent processes or real LLM invocation, and reports `transfer_status=READY_NOT_SENT`.
- `OPENAI_AVAILABLE=false`; the real OpenAI six-agent E2E and real-task six-agent E2E steps were skipped.
- The separate runtime-proof workflow's runtime, verifier, replay, Human Gate, and artifact steps were skipped; it produced no artifact.
- The Docker inspect snapshot recorded the container as `running` but health status `unhealthy`. Runtime logs show HTTP 200 responses. The health discrepancy is unresolved; a stable healthy window is not established.
- The manifest status is `COMPLETE_WITH_OPTIONAL_SKIPS`. It verifies artifact presence and SHA-256 integrity, not the semantic correctness of every artifact or container health.

This proves a bounded deterministic test-container flow, not production operation, real-model execution, isolated multi-process agents, external payment, or customer-facing service availability.

## Pull-request consolidation

- **#442 — merged.** Evidence-manifest fix is on main. Review was self-approved; future production changes require independent review.
- **Legacy fork `krzys167-crypto/OLA` — not canonical.** GitHub marks it as a fork; its `main` points to `d2dd11c8dd964d4c846bcab4e74b2d02b77a9f4a` (created 2026-10-28), materially behind the canonical non-fork repository. It has 10 open PRs. Do not treat its branch/PR set as part of the current release train; cherry-pick only individually reviewed changes after exact diff and provenance checks.
- **#433 — open draft.** Exact-head workflow runs reported success, but the PR has no submitted reviews. Keep draft until independent review and exact-head checks are revalidated.
- **#434 — open P0 security draft.** Latest head `d4e7f656a7db9b36557c0cc468089c41ac8f80c5`; base SHA `3090e9f4c108127e7cb1399a59293ede15e418bf` is behind the audited mainline. No workflow runs were returned for that exact head and no submitted reviews exist. Its manual RLS proof is limited to a disposable child branch with synthetic data; the actual Python migration command, DELETE isolation, full app integration, and independent security review remain unverified. Rebase and rerun before considering integration.
- **#440 — open draft, not mergeable.** 577 commits and 204 changed files, based on `integration/release-guarded-flow-20261026`, not main. Do not merge as a single consolidation unit.
- **#436 — open P0/security/release draft.** Revert candidate for the production-gate manifest change; requires explicit analysis against current main before any action.
- **#40, #60, #64, #362, #368 and other integration/security drafts** remain separate candidates. Do not bulk-merge overlapping stacks. Compare each against main, identify shared dependencies, and select one canonical release train.

## Repository identity and duplicate project surface

There are two distinct repositories named OLA:
- Canonical non-fork: `krzysztofcieciwa07-ship-it/OLA`, repository ID `1328264236`, main at `c2184053e0a4ef09ad4e83335065a37e0cc5d894`.
- Legacy fork: `krzys167-crypto/OLA`, repository ID `1398910353`, `fork=true`, main at `d2dd11c8dd964d4c846bcab4e74b2d02b77a9f4a`.

This split is a major source of operational ambiguity. Deployment, release evidence, and new PRs must target the canonical non-fork repository. The fork should remain untouched until its open changes are classified; do not bulk-sync or delete it.

## Deployment and database

Railway staging environment: `49e9669f-ac25-41a1-a366-1fc458c73484`.
- API service `ola-fastapi-api`: offline; latest deployment `15ce99c5-c281-42dd-a282-5b2a5c4de213` failed.
- Worker service `ola-paid-order-worker`: offline; latest deployment `bcb22801-af74-4eae-9d13-d08f35fac893` failed.
- Both service configurations point to `main` at the older source SHA `81a9156fe0070743e7ab7a621783f6e5499b3f4e`, not the PR #442 merge SHA. No pending Railway work was reported.
- API pre-deploy runs `python scripts/migrate_postgres.py`; worker waits for the PostgreSQL schema. These commands are configured but have not been proven in a successful live deployment.

Neon isolated branch: `br-silent-dew-baqhg9ex`.
- 10 public tables are present.
- `ola_schema_migrations` currently contains exactly four versions: `ola_evidence_v5_monotonic_writer_v1`, `ola_paid_order_outbox_v1`, `ola_paid_order_privacy_v2`, `ola_paid_order_report_review_v3`.
- Required Human Gate and Revolut migrations are not recorded in this branch.
- No manual migration was run during this audit.

## Release decision

**NO-GO for production.** Do not enable customer traffic, real transfers, or production payment execution based on the current evidence.

## Required closure sequence

1. Fix and explain the Docker healthcheck discrepancy; require a continuous healthy stability window and fail the gate when health is unhealthy or unknown.
2. Run the real NINA → IGOR → independent verifier flow with the intended provider and isolated agent processes; retain exact-SHA provenance and all runtime artifacts. Keep OpenAI skips explicit.
3. Rebase #434 onto current main, run the actual migration command on a disposable Neon child, and automate cross-tenant SELECT/INSERT/UPDATE/DELETE, missing-context, replay, pooled-connection reuse, webhook, and worker tests.
4. Obtain independent security review and verify protected-main required checks. Self-approval is not independent approval.
5. Resolve Railway billing entitlement, update the deployment source to the current approved main SHA, deploy API and migrations, then worker, and verify `/healthz`, `/readyz`, schema ledger, roles, and stable replica health.
6. Run a real end-to-end task with Human Gate, verify `run.start -> run.end`, provenance, evidence manifest, tenant isolation, SLI, and fault recovery. Keep external payment in test mode until explicit release approval.
7. Only then issue a new production GO/NO-GO decision.

## Change safety

This consolidation created documentation only on a separate branch. It did not modify main, merge additional PRs, delete branches, deploy Railway services, alter Neon data, run migrations, or send payments.
