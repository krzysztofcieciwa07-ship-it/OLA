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


OIDC ID-token audience handling is exact: this deployment trusts one configured client audience and rejects tokens with additional or malformed audiences. When an `azp` claim is present, it must equal the configured client audience.

## Membership revocation serialization

The current integration also serializes authorization reads with out-of-band membership grants/revocations:

- The API submission transaction acquires a tenant-scoped PostgreSQL advisory transaction lock and re-resolves the approver membership/version before writing the approval record and outbox job.
- The worker acquires the same lock before revalidating author/reviewer membership and consuming the one-use nonce with the durable RUNNING claim.
- A database trigger acquires the same advisory lock for every INSERT/UPDATE/DELETE on `human_gate_memberships`; changing a membership's tenant is rejected. Runtime retains SELECT-only membership privileges.
- `tests/test_postgres_integration.py` observes the revocation transaction blocked on PostgreSQL's actual `pg_stat_activity.wait_event='advisory'`, then verifies the revocation commits after the runtime transaction releases the lock.

This defines the authorization linearization point at the committed one-use nonce + worker claim. A revocation that obtains the lock first prevents the claim; a revocation that occurs after the committed claim does not retroactively cancel that already-authorized operation. Post-claim interruption/reconciliation remains a separate operational control.

Nonce storage is independently protected by PostgreSQL `ENABLE + FORCE RLS` with exactly one tenant policy, separate from the membership policy. The runtime must set the transaction-local tenant scope before nonce reads or inserts; startup rejects a missing, duplicated or semantically different nonce policy, and runtime cannot own/bypass the nonce table RLS.


Membership rows are not physically deletable in either PostgreSQL or SQLite; revocation is represented by an inactive row with a new version. This prevents a deleted principal from being reinserted at the same ID/version and reviving an unexpired signed approval.

Membership version is enforced by the database trigger, not only by the admin workflow: every UPDATE must advance `membership_version` by exactly one. A revoke/re-activate cycle therefore cannot resurrect an older signed approval, even when the previous envelope is still inside its five-minute TTL. Startup requires the `ola_human_gate_membership_version_guard_v1` migration marker and verifies the trigger contains this rule.

## Remaining scope boundary

Signed OIDC Human Gate is wired for paid-order execution only. Legacy API-key execution approval stays blocked, and customer report review/delivery remain fail-closed until a separate signed `report_reviewer` envelope and nonce lifecycle is implemented. No live OIDC provider, fingerprint key, KMS/HSM signer, PostgreSQL migration or production acceptance has been provisioned by this branch.
