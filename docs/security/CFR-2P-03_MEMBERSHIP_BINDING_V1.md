# CFR-2P-03 — OLA-owned tenant membership binding v1

**Implementation state:** Draft mainline integration candidate, 2026-12-03. It is not merged or deployed, and no production/staging database migration has been run.

## Identity and principal mapping

The caller must first obtain a `VerifiedSubject` from the bounded OIDC RS256 verifier. JWT role/group claims are not authorization. The resource tenant must be a canonical UUID and must exactly match the verified tenant claim. A dedicated tenant-scoped HMAC-SHA-256 fingerprint is computed from the exact issuer/subject tuple; raw subject and token are not stored.

The resolver returns one current OLA-owned membership row with:
- tenant, issuer, fingerprint/key ID;
- internal principal UUID;
- explicit role (`requester`, `execution_approver`, `report_reviewer`);
- positive membership version and active/revoked state.

Missing, duplicate, wrong-tenant, wrong-role, inactive or revoked membership fails closed. Requester and execution approver must be different principals. Role authority comes only from the membership database, never from JWT custom claims or API-key labels.

## PostgreSQL isolation and privileges

The candidate adds a `human_gate_memberships` table with a unique tenant/issuer/fingerprint binding and constrained role/version/revocation fields. Migration version `ola_human_gate_membership_v1` creates the table. Migration version `ola_human_gate_membership_rls_v1` enables and forces PostgreSQL row-level security and installs one exact `FOR ALL` policy whose `USING` and `WITH CHECK` expressions bind `tenant_id` to transaction-local `ola.human_gate_tenant_id`.

The application calls `set_human_gate_tenant_scope()` only after the verified token tenant matches the canonical resource tenant. The helper uses PostgreSQL `set_config(..., true)`, checks that the current transaction cannot switch tenant, and is a no-op for SQLite tests. Membership queries retain explicit tenant predicates as a second check. The paid-order worker establishes the same scope before its second membership read.

Startup schema verification rejects:
- missing tables or migration markers;
- missing, duplicated or semantically different RLS policy;
- RLS not enabled or not forced;
- a runtime role that owns the membership table, is superuser or has `BYPASSRLS`;
- membership write privileges on the runtime role (runtime must be SELECT-only).

Membership grants/revocation remain out-of-band admin operations. The append-only nonce ledger separately permits runtime SELECT/INSERT only and rejects UPDATE/DELETE with database triggers.

**Important boundary:** a custom PostgreSQL GUC is transaction context, not a cryptographic identity. A role able to execute arbitrary SQL can set it itself. This RLS policy protects against omitted tenant predicates and accidental cross-tenant access; it does not contain arbitrary SQL execution under a compromised runtime credential. Parameterized queries, SQL injection prevention, least-privilege grants, a non-owner/non-`BYPASSRLS` runtime role, and independent review remain mandatory.

## Signed approval and paid-order execution integration

The Draft candidate also wires the membership resolver into the signed approval challenge/submission flow and the paid-order worker. The worker sets the tenant scope before loading author/reviewer memberships and rechecks their current roles and membership versions. It then verifies the trusted Ed25519 envelope against configured public keys, verifies exact request/effect/order/job/source/policy/evidence bindings and consumes the one-use nonce in the same PostgreSQL transaction as the durable job claim. The worker does not accept a legacy API-key `APPROVED` flag as sufficient authorization for a paid-order side effect.

No external signing service or private key is included. The API receives an externally signed envelope and verifies it against a server-managed trust store. The current worker does not perform IdP session introspection after signing; it checks the signed session fingerprint, step-up attributes and short approval validity.

## Tests

The candidate includes SQLite resolver/identity/contract tests, mocked OIDC and Ed25519 negative tests, PostgreSQL RLS tests for:
- absent tenant scope returns no memberships;
- tenant A can read only A and tenant B only B;
- a transaction cannot switch tenant scope;
- transaction-local scope does not leak after commit;
- primary-key lookup cannot cross tenant boundaries;
- extra permissive policy and runtime `BYPASSRLS` are rejected.

The full repository CI must run again against the Draft PR's exact commit. Historical green checks on closed PR #282/#289/#290/#291 branches are not evidence for the current mainline integration.

## Remaining operational gates

- independently reviewed OIDC issuer/JWKS, audiences, ACR/AMR and source trust settings;
- secure identity-fingerprint HMAC key provisioning and rotation;
- out-of-band membership grant/revoke procedure and owner audit;
- external KMS/HSM signer, trusted-key lifecycle and emergency revocation;
- PostgreSQL migration using a dedicated owner role and verified restricted runtime role;
- staging two-person approval/replay/tamper drill;
- cutover policy for legacy pending orders without signed envelopes;
- independent human acceptance and separately authorized deployment.

No staging or production DB writes, membership grants, signing, order execution or deployment are performed by this Draft candidate.
