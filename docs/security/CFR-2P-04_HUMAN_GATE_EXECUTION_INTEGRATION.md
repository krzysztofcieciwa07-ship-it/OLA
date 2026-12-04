# CFR-2P-04 — Signed Human Gate execution integration and PostgreSQL tenant RLS

**Candidate status:** Draft implementation for review. It wires the OIDC reviewer flow, OLA-owned membership lookup, externally signed Ed25519 approval, paid-order worker verifier, and one-use PostgreSQL nonce ledger. It does not configure a live identity provider, provision real memberships, add a signing service, migrate a production database, or deploy.

## Authorization chain

1. The API verifies a bearer token against the bounded OIDC RS256/JWKS contract already present in OLA.
2. The verified (issuer, subject) is mapped to an OLA-owned, tenant-scoped membership record. The JWT tenant claim must be a canonical UUID equal to the exact resource tenant; it never grants a role.
3. The reviewer must have the current `execution_approver` membership, fresh step-up claims and a session-bound fingerprint. The order author must have `requester`; self-approval is rejected.
4. OLA returns a short-lived canonical signing challenge. The private Ed25519 key remains outside OLA (KMS/HSM or other externally controlled signer). OLA only verifies the signed envelope against a separately configured public-key trust store.
5. The accepted envelope is bound to the exact tenant, order ID, request digest, payment/checkout evidence, current evidence tip, source commit, policy digest, operation ID and expiry. The route atomically appends the approval evidence and one queued outbox job.
6. The worker re-verifies the envelope, source/policy, live membership, evidence tip, payment record and exact job before consuming the nonce. PostgreSQL atomically enforces one-use approval ID and nonce through unique constraints; the nonce insert and durable execution claim are committed in the same transaction before the external runner begins.
7. Approval authorizes only the one `QUEUE_SINGLE_EXECUTION` effect. The approval record explicitly does not authorize deployment or production.

## PostgreSQL tenant isolation

The membership table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, with exactly one `FOR ALL` policy. Both `USING` and `WITH CHECK` compare the row tenant to transaction-local `ola.human_gate_tenant_id`. The app helper uses `set_config(..., true)`, rejects tenant switching within a transaction, and runs before membership lookups. The resolver also keeps an explicit tenant predicate.

The runtime role must not own the membership table, be superuser, or have `BYPASSRLS`. It must have SELECT-only rights on `human_gate_memberships`; membership grant/revoke remains an out-of-band owner operation. The nonce ledger permits SELECT/INSERT only and has append-only UPDATE/DELETE triggers. Startup schema verification rejects a missing, duplicated, permissive or semantically different RLS policy.

**Trust limitation:** a custom PostgreSQL GUC is transaction context, not a cryptographic identity. A role capable of arbitrary SQL can set it directly. RLS protects against omitted tenant predicates and ordinary cross-tenant ORM mistakes; it does not contain arbitrary SQL executed with a compromised runtime credential. Least privilege, SQL-injection prevention and independent DB-owner review remain required.

## Membership revocation serialization and execution boundary

PostgreSQL uses one tenant-scoped transaction advisory lock for both runtime authorization and out-of-band membership mutations. The BEFORE INSERT OR UPDATE OR DELETE trigger on human_gate_memberships acquires the lock; changing tenant_id on an existing membership is rejected. The runtime lock helper uses the same key derivation and transaction-scoped lock.

The signed-approval acceptance transaction acquires the evidence-chain lock, then the membership lock, re-resolves the reviewer membership while holding the lock, checks the signed membership version, and only then appends the approval evidence and durable outbox job. The worker claim transaction locks the job, evidence chain and membership scope, then revalidates the signed envelope and current author/reviewer memberships before atomically consuming the one-use nonce and committing the RUNNING claim.

This gives a defined serialization point:

- If a grant/revocation transaction obtains and commits the membership lock first, a later signed approval acceptance or worker claim re-reads the new membership state and rejects an inactive, changed-version or missing reviewer.
- If the worker's claim transaction commits first, that single operation has crossed the authorization boundary. A later revocation prevents subsequent claims but does not retroactively cancel an already committed running job or external side effect. Immediate cancellation of in-flight work requires a separate cancellation protocol and provider-side idempotency/cancellation semantics; this lock does not claim distributed atomicity with external execution.

The PostgreSQL integration test holds the runtime authorization lock, starts an out-of-band revocation and observes the actual pg_stat_activity wait_event='advisory' state before releasing the runtime transaction. It does not infer a lock wait from elapsed sleep alone. Schema startup verification fails closed if the membership serialization migration marker or trigger definition is missing, has the wrong event set, or no longer contains the tenant-keyed advisory lock / tenant immutability guard.


## Tests added

- OIDC step-up claim shape and session fingerprint.
- Tenant membership/role/revocation checks and signed approval contract.
- Signed paid-order route and worker replay checks.
- PostgreSQL tests for exact RLS policy, extra permissive policy rejection, `BYPASSRLS` rejection, runtime membership write privilege rejection, tenant A/B isolation, primary-key isolation, transaction-local context reset, and no tenant switching in one transaction.

PostgreSQL tests are skipped when `OLA_TEST_POSTGRES_URL` is not configured. A green SQLite unit suite is not a substitute for these PostgreSQL integration tests.

## Human gates still required

- Provision and verify OIDC issuer, audience, tenant claim and JWKS URL.
- Provision the identity fingerprint key and record its key ID/rotation process.
- Approve and provision the Ed25519 signer outside OLA; configure only the trusted public key in OLA.
- Have the DB owner approve migration, exact RLS policy, runtime-role grants and out-of-band membership administration.
- Run the PostgreSQL integration suite against a disposable PostgreSQL instance and run the complete exact-SHA workflow suite.
- Perform an independent security review and a real human acceptance test before any production use.

No production migration, secret write, merge or deployment is part of this Draft PR.
