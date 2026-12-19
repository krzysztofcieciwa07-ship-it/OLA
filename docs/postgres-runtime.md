# OLA PostgreSQL runtime — paid-order / evidence path

## Runtime selection

Set `OLA_DATABASE_URL` (preferred) or `DATABASE_URL` to a PostgreSQL DSN. Plain
`postgresql://` and legacy `postgres://` URLs are normalized to the SQLAlchemy
`postgresql+psycopg://` dialect. If neither variable is set, the application
keeps the existing SQLite path selected by `OLA_EG_DB_PATH`.

The runtime uses Psycopg 3. The driver is pinned in `requirements.txt`.

## Migration and roles

PostgreSQL DDL is intentionally not run by the API or worker at startup. Run
this once per deployment using a dedicated schema-owner/migration role:

```sh
export OLA_DATABASE_MIGRATION_URL='postgresql://migration_user:...@host:5432/ola'
python scripts/migrate_postgres.py
```

The migration script creates missing ORM tables, installs the two evidence
append-only triggers, and records `ola_paid_order_outbox_v1` in
`ola_schema_migrations`. It is additive: it does not alter existing columns,
delete data, or copy records from the SQLite database. Do not point an existing
production tenant at the new database until a separately reviewed data-transfer
and reconciliation procedure has been run. Future column changes require a
new explicit migration.

The API and worker must use `OLA_DATABASE_URL` with a separate runtime role.
Grant only the required DML privileges. In particular, `evidence_records`
should grant `SELECT, INSERT` to the runtime role, not `UPDATE`, `DELETE` or `TRUNCATE`.
The application verifies required tables and trigger presence on startup and
fails closed if they are missing. The migration role must not be used as the
runtime credential.

Example minimum grants for the current payment/evidence tables (adapt the
role name and include other OLA tables when deploying the complete API):

```sql
GRANT USAGE ON SCHEMA public TO ola_runtime;
GRANT SELECT, INSERT ON tenants TO ola_runtime;
GRANT SELECT ON api_keys TO ola_runtime;
GRANT SELECT, INSERT ON evidence_records TO ola_runtime;
GRANT SELECT, INSERT, UPDATE ON stripe_events, checkout_orders,
    checkout_order_controls, checkout_execution_jobs TO ola_runtime;
GRANT SELECT ON ola_schema_migrations TO ola_runtime;
```

## Transaction policy

- Evidence sequence allocation is serialized per tenant with
  `pg_advisory_xact_lock(bigint)` held until transaction completion.
- Human Gate revalidates the evidence tip under the same tenant lock and locks
  the order/control rows with `SELECT ... FOR UPDATE`.
- Worker claims the outbox row with `SELECT ... FOR UPDATE`, then obtains the
  tenant chain lock before writing the `execution_started` evidence.
- Worker finalization locks the job row and tenant chain before recording the
  result. Stale `RUNNING` jobs are not auto-replayed; they enter
  `INTERRUPTED` and require manual reconciliation.
- SQLite continues to use `BEGIN IMMEDIATE`.

## Verification boundary

`tests/test_postgres_integration.py` uses a real isolated PostgreSQL schema and
checks least-privilege runtime access, concurrent evidence appends, sequence
continuity, hash-chain validity, rejection of evidence UPDATE/DELETE by the
append-only triggers, and startup rejection when UPDATE/DELETE/TRUNCATE are
granted to the runtime role. GitHub Actions runs that test against a PostgreSQL
service. A local SQLite test run is not a substitute for this PostgreSQL job.

This change does not by itself prove production failover, connection-pool
sizing, backup/restore, TLS enforcement, tenant-specific RLS, external LLM
execution, report review, or customer delivery. Those remain separate gates.


## Signed tenant context — pre-RLS migration

After the base PostgreSQL schema migration, the signed tenant verifier can be
installed explicitly:

```sh
export OLA_DATABASE_MIGRATION_URL='postgresql://migration_user:...@host:5432/ola'
export OLA_DATABASE_RUNTIME_ROLE='ola_runtime'
export OLA_TENANT_CONTEXT_SECRET='<random secret of at least 32 bytes from the secret manager>'
export OLA_TENANT_CONTEXT_KEY_ID='tenant-context-k1'
python scripts/migrate_tenant_context.py
```

The same `OLA_TENANT_CONTEXT_SECRET` and key ID must be provisioned in every
API/worker runtime environment before PostgreSQL requests are served. Do not
put either value in source control, build arguments, logs, or issue comments.
The migration installs:

- `ola_private.trusted_tenant_id()`: a fixed-search-path SECURITY DEFINER
  verifier that binds tenant ID, transaction ID, `session_user`, key ID and
  HMAC. The private key table is owned by a NOLOGIN `ola_context_owner` role;
  the runtime cannot read it.
- `ola_auth.resolve_api_key()`: an exact-key-hash resolver owned by a separate
  NOLOGIN `ola_auth_owner` role. That role has BYPASSRLS but only SELECT on
  `api_keys`; the runtime receives EXECUTE, not direct SELECT.
- `ola_auth.api_key_identity_matches()`: a tenant-bound role check that only
  returns a boolean after `trusted_tenant_id()` validates the active signed
  tenant context.

Application SQLAlchemy sessions install transaction-local context after the
API key resolver authenticates the key. HMAC material is transaction-bound,
session-user-bound and constant-time verified in Python; caller-set GUC values
alone are never accepted as authority. Connection-pool reuse is bounded by
transaction-local settings, and each request execution context is cleared at
the HTTP boundary.

**This migration does not enable RLS.** It is a prerequisite layer only.
Signed provider webhook resolution, worker queue claiming/execution and all
other system-level cross-tenant paths still need separate, narrow capabilities
and negative PostgreSQL tests. Do not enable policies or revoke other grants
until those paths are migrated. Production GO remains BLOCKED.


### Provider webhook tenant binding

Stripe and Revolut webhook processing now enters a scoped tenant context only
after provider signature verification and an authoritative provider API read.
Stripe requires canonical OLA tenant/order UUID metadata. Revolut payment and
terminal events require canonical tenant/order metadata plus a matching
merchant reference; refund handling retrieves the original payment and derives
the tenant from that authoritative original-order metadata. The scoped context
is reset in a `finally` block on every return or exception.

This is still not the worker boundary. The outbox scanner currently performs a
cross-tenant queue read, and the worker/refund-reconciliation process needs a
separate least-privilege queue capability and verified tenant resolution before
RLS can be enabled.


### Worker queue capability

The PostgreSQL worker must use a separate login role and connection URL. Provision
a non-privileged LOGIN role such as `ola_worker_runtime` outside the repository,
store its credentials in the worker service secret manager, and set:

```sh
export OLA_DATABASE_WORKER_ROLE='ola_worker_runtime'
export OLA_DATABASE_URL='postgresql://ola_worker_runtime:...@host:5432/ola'
```

Then rerun `python scripts/migrate_tenant_context.py` with the migration URL.
When `OLA_DATABASE_WORKER_ROLE` is set, the command installs:

- `ola_worker.pending_job_ids()`, executable only by the worker login, for a
  bounded queue scan without granting the worker direct cross-tenant queue reads.
- `ola_worker.resolve_job_tenant()`, an exact job-ID resolver available to the
  API and worker roles. Paid-order execution resolves the tenant before opening
  its work sessions, then runs the full execution path in signed tenant scope.
- A NOLOGIN `ola_worker_owner` role with BYPASSRLS but SELECT on
  `checkout_execution_jobs` only. It owns the two narrow queue functions.

The worker login must not inherit `ola_migrator`, `ola_auth_owner`,
`ola_context_owner`, or `ola_worker_owner`. It must not be a table owner or
have elevated PostgreSQL attributes. This migration still does not grant the
worker broad application-table access or enable RLS; those grants belong in
the later reviewed RLS migration after negative tenant-isolation tests.


### Disposable worker capability proof

On the disposable Neon child branch `br-wispy-sun-bamgehdw`, the worker-only
queue function was installed and checked under separate database roles:

- `ola_worker_runtime` can execute `ola_worker.pending_job_ids()`; it returned
  an empty result because the test branch contained no execution jobs.
- `ola_runtime` cannot execute the queue scanner, but can execute the exact
  `resolve_job_tenant(job_id)` function used by the internal worker endpoint.
- Neither role has direct SELECT on `checkout_execution_jobs` through the
  tested role grants; neither can directly SELECT `api_keys`.
- Both queue functions are owned by NOLOGIN `ola_worker_owner`; it has
  BYPASSRLS but SELECT on the execution queue only.
- The parent staging branch and production were not changed; no RLS policy
  was enabled.


## Tenant-wide FORCE RLS — explicit final migration

The tenant-wide enforcement step is intentionally separate from the signed
identity foundation. It is not run at application startup. After the signed
tenant migration and worker capability migration are installed, all event
inbox rows must be mapped to tenants; the migration fails closed if any
`stripe_events` or `revolut_events` row remains unowned.

The opt-in command is:

```sh
export OLA_ENABLE_TENANT_RLS=CONFIRM
python scripts/migrate_tenant_rls.py
```

This command checks:
- runtime and worker roles are LOGIN roles without elevated attributes or
  membership in migration/SECURITY DEFINER owner roles;
- the signed verifier, API resolver, worker queue and provider reconciliation
  functions exist;
- all tenant references are non-null and resolve to `tenants.id`;
- the live PostgreSQL HMAC verifier accepts a correctly signed transaction
  and rejects a tampered signature;
- every expected table has exactly the intended tenant policy, then enables
  and forces RLS and verifies the catalog flags.

The enforced tables are `tenants`, `api_keys`, checkout orders/controls/jobs,
report reviews, evidence records, evidence-chain modes, Stripe inbox and
Revolut inbox. The global migration ledger remains migration-only. The worker
login receives only the DML needed for its tenant-scoped job/refund flows after
RLS is active; its cross-tenant scans remain inside the narrow queue functions.

Do not run this command on the staging parent or production until the
independent-session audit, cross-tenant negative tests, backup/restore proof,
worker secret provisioning and independent security review are complete.


### Disposable FORCE RLS acceptance evidence (manual SQL equivalent)

On Neon child branch `br-wispy-sun-bamgehdw` only, I applied the equivalent
tenant policies and verified the PostgreSQL catalogs:

- All 10 tables (`tenants` plus the 9 `tenant_id` tables) report
  `relrowsecurity=true`, `relforcerowsecurity=true`, and exactly one
  `ola_tenant_isolation_v1` policy.
- Catalog check found zero null tenant references and zero orphan tenant
  references across all 9 tenant-bearing tables.
- A correctly signed tenant-A transaction sees only tenant A's order and job.
  A new transaction with no tenant context sees zero orders and jobs.
- Changing the tenant GUC from A to B while retaining A's signature makes
  `trusted_tenant_id()` return NULL and the RLS query returns zero rows.
- Attempted cross-tenant INSERT is rejected by the RLS `WITH CHECK` policy.
  Cross-tenant UPDATE returns zero rows.
- Direct runtime SELECT on `api_keys` is denied at the privilege layer;
  the narrow role resolver still returns true only for the matching signed
  tenant and API role.
- The worker role can call the bounded queue scanner and receives job IDs;
  the API runtime role is denied EXECUTE. Without tenant context, the worker
  sees zero direct job rows; with signed tenant-A context, it sees only A's
  job. Job-to-tenant resolution returns the expected tenant.
- A subsequent transaction showed an empty tenant GUC and zero visible orders,
  demonstrating transaction-local context did not leak across pool reuse.

This was a manual SQL proof on a disposable child branch, not execution of the
new Python migration command. The cross-tenant DELETE case and full application
test suite remain to be verified. No changes were applied to the parent
staging branch or production, and no Railway service was deployed.


The API runtime deliberately does not receive EXECUTE on the cross-tenant
Revolut order/refund scanners. The legacy internal HTTP reconciliation route
now returns 503 after worker-token verification; reconciliation runs only from
`scripts/run_paid_order_worker.py` using the dedicated `ola_worker_runtime`
database identity. Exact job-to-tenant resolution remains available to the
API runtime because the protected internal paid-order execution endpoint needs
that single-row capability.


Before the final RLS command, provide both actual service connection URLs
(they must authenticate as the named least-privilege roles):

```sh
export OLA_DATABASE_RUNTIME_URL='postgresql://ola_runtime:...@host:5432/ola'
export OLA_DATABASE_WORKER_URL='postgresql://ola_worker_runtime:...@host:5432/ola'
export OLA_DATABASE_RUNTIME_ROLE='ola_runtime'
export OLA_DATABASE_WORKER_ROLE='ola_worker_runtime'
```

The command verifies both URLs before migration, checks role attributes,
API-key table denial and scanner separation, then verifies that both service
roles see zero checkout rows without a signed tenant context after FORCE RLS.
A wrong URL, role mismatch, inherited privilege, or missing worker capability
halts the command before any policy change.
