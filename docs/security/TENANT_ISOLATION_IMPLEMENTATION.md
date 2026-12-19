# Tenant isolation implementation contract

Status: implementation design / preflight only. No database or runtime changes are authorized by this document.

## Verified staging inventory

Source: Neon project `red-surf-47816548`, branch `br-long-silence-ba4v85h4`, database `ola_staging`, read on 2026-12-19.

All 10 public tables currently report `relrowsecurity=false`, `relforcerowsecurity=false`, and zero policies.

| Table | Classification | Required treatment |
|---|---|---|
| `api_keys` | tenant-owned credential records; global key-hash lookup is required during authentication | RLS with a narrowly scoped authentication resolver; do not expose cross-tenant key rows |
| `checkout_execution_jobs` | tenant-owned work queue | tenant RLS plus a separately authorized worker claim/execute path |
| `checkout_order_controls` | tenant-owned approval state | tenant RLS |
| `checkout_orders` | tenant-owned paid-order records | tenant RLS; webhook correlation must not bypass policy |
| `checkout_report_reviews` | tenant-owned report-review state | tenant RLS |
| `evidence_records` | tenant-owned evidence | tenant RLS; preserve append-only and chain invariants |
| `ola_evidence_chain_modes` | tenant-owned evidence-chain state | tenant RLS; trigger functions must retain only required privileges |
| `tenants` | tenant root/registry | explicit tenant self-read policy; writes owner/migration-only |
| `stripe_events` | provider webhook inbox, currently no `tenant_id` column | classify as system inbox; constrain reads/writes to webhook/worker service boundary or add a verified tenant binding |
| `ola_schema_migrations` | global schema metadata | no tenant RLS; migration-role only |

The current staging snapshot does not contain `revolut_events`; do not infer that it exists in every environment. The migration must inspect actual schema versions and handle this difference explicitly.

## Security design constraints

1. **Do not deploy policies that depend only on a caller-settable custom GUC.** PostgreSQL custom settings such as `ola.tenant_id` can be set by the SQL session. Such a policy is useful defense against accidental unscoped queries, but is not a hardened boundary against SQL injection by itself.
2. Resolve tenant identity from a verified credential through a narrowly scoped database/API boundary. Never accept a client-supplied `tenant_id` as proof of identity.
3. Authentication lookup, provider webhooks, and worker queue claims are cross-tenant/system operations. Give each a deliberately bounded interface (e.g. narrowly scoped SECURITY DEFINER functions with fixed `search_path`, strict input binding, EXECUTE grants only, and immutable audit records), rather than broad table bypass.
4. API and worker runtime roles must not own tenant tables, inherit owner roles, or have `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, or `REPLICATION`.
5. Migration role is separate and never used by API/worker processes.
6. RLS must be enabled and forced on every tenant-owned table. Policies must be verified semantically at startup and in CI; unknown tables with a `tenant_id` column fail the gate until explicitly classified.
7. Keep tenant scoping transaction-local and ensure connection-pool reuse cannot leak identity between requests.
8. Preserve payment webhook idempotency, evidence append-only triggers, advisory locks, signed Human Gate nonce consumption, and rollback semantics.

## Required implementation sequence

### A. Inventory and contract tests
- Enumerate tables, columns, foreign keys, views, functions, triggers, owners, grants, RLS flags and policies on each environment.
- Add a classification manifest for every table: tenant-owned, global-system, or migration metadata, with a named access path and owner.
- Add negative tests for missing tenant context, cross-tenant reads/writes, tenant-id spoofing, connection-pool reuse, API-key resolution, webhook correlation, and worker queue claims.

### B. Trusted identity propagation
- Implement a trusted tenant-context boundary before enabling RLS.
- Cover HTTP API requests, synchronous/background work, payment webhooks, worker claim/execute cycles, and internal scheduled jobs.
- Do not use a raw request header, arbitrary `SET app.tenant_id`, or client JSON as the authority.
- Verify that all DB sessions in one operation receive the same verified tenant and that context is cleared at transaction end.

### C. Database enforcement
- Add versioned, additive migration(s) for RLS, policies, grants and required narrowly scoped database functions.
- Protect `api_keys` authentication lookup and system inbox/worker paths explicitly.
- Backfill or quarantine records that cannot be assigned to a tenant with trustworthy evidence; never guess tenant ownership.
- Test the migration on a disposable Neon branch and validate rollback before staging.

### D. Runtime and release
- Run PostgreSQL contract tests using the actual least-privilege runtime role.
- Verify every table classification against live catalog metadata.
- Deploy to staging only after API, webhook and worker tests pass; monitor a stability window.
- Production remains NO-GO until independent review, signed release attestations, Human Gate, restore/rollback drill, and external OIDC/KMS configuration are proven.

## Acceptance criteria

- Every tenant-owned table has RLS enabled and forced, with exactly the expected policy set.
- Cross-tenant read, insert, update, delete and foreign-key substitution tests fail closed.
- Unauthenticated API-key lookup can resolve only the supplied credential, not enumerate tenant keys.
- Webhooks can correlate verified provider events without gaining general tenant-table access.
- Worker claims cannot expose or execute another tenant's job outside the trusted worker boundary.
- No runtime role owns protected tables or has bypass/DDL privileges.
- Pool reuse, concurrent requests, retries, and transaction rollback cannot leak or retain tenant context.
- All existing paid-order, evidence-chain, and Human Gate contract tests remain green.

## Explicit non-goals

- No direct change to `main`.
- No migration applied to the live staging or production parent branch.
- No service restart/deploy, secret rotation, payment action, or customer data modification.
- No production GO based only on CI success.


## Verified application integration inventory (2026-12-19)

The first implementation pass must not enable RLS until all independent SQLAlchemy session paths are migrated. A source scan of `main` found direct `SessionLocal` use in at least these application/runtime modules:

- `app/main.py` — API-key authentication, checkout creation/retrieval, payment-success callback, evidence endpoints, webhook entry points, approval/review/delivery routes.
- `app/stripe_webhook.py` — signed provider event correlation and durable inbox/order transitions.
- `app/revolut_merchant.py` — provider order correlation, refund inbox and reconciliation.
- `app/order_approval.py` — preflight provider read and approval transaction.
- `app/paid_order_execution.py` — job claim, execution validation, provider revalidation and finalization.
- `app/report_review.py` — report review and customer delivery.
- `app/nina_workflow_gate.py`, `app/nina_execution.py`, `app/business_runtime.py`, `app/agent_runtime.py` — internal orchestration and tenant evidence/RAG reads.
- `scripts/run_paid_order_worker.py` — independent worker process and queue scan.

This confirms the boundary is not a single FastAPI request dependency. The implementation must provide explicit, distinct trusted capabilities for (1) authenticated tenant requests, (2) signed provider webhook processing, (3) authenticated worker queue operations, and (4) migration/maintenance. A blanket tenant context around the HTTP request would leave webhook and worker sessions unprotected and could break valid cross-tenant system work.

### CI evidence for this preflight commit

- Commit: `15f511034568ad5097cc4f2487c54f2a4aab38ea`
- Push workflow run: `50408364622` — completed SUCCESS.
- Job `build-linux`: install, critical lint, application tests and offline signed-approval contract tests all completed SUCCESS.
- This run validates the documentation/preflight commit only. It does not validate RLS, PostgreSQL tenant isolation, or production readiness.

### Current implementation gate

**BLOCKED — do not apply RLS or deploy.** The current application still opens independent sessions without a common trusted tenant capability. The staging catalog still has no RLS policies. The API-key verifier uses application-side scrypt with `OLA_API_KEY_PEPPER`; the database cannot safely derive tenant identity from a caller-supplied tenant ID or a caller-settable GUC. A secure implementation needs a reviewed credential-to-tenant capability and separate system capabilities for webhook/worker paths, followed by PostgreSQL integration tests under the actual runtime role. The preflight branch intentionally contains no speculative SQL policy or migration that could create a false security boundary.
