# Human Gate v1 — production release block

**Status (2026-12-04): BLOCKED — real human approval is not integrated.**

## Enforced behavior

The paid-order execution approval, execution worker, customer-report approval,
report retrieval/delivery, NINA DAG approval and NINA candidate approval paths
now fail closed with HTTP 503. No configuration flag can enable the previous
API-key-only behavior. The API-key roles remain useful for tenant scoping and
legacy business-logic tests, but they are not accepted as proof of human
identity or approval.

The legacy API-key tests use a local monkeypatch in the test process only.
Dedicated regression tests restore the production guard and assert that:
- an API-key `execution_approver` cannot queue a paid-order job;
- an API-key `report_reviewer` cannot approve or release a report;
- none of the blocked paths writes approval, execution, or delivery evidence.

## Required implementation before removing the block

1. Verify an OIDC RS256 token against an exact issuer, audience and HTTPS JWKS
   host allowlist; never infer roles from JWT claims.
2. Resolve `(issuer, subject)` against OLA-owned, tenant-scoped membership
   records. Persist explicit principal IDs, role grants, membership versions,
   revocation state and audit provenance.
3. Require recent step-up authentication with an explicit approved `acr`/`amr`
   policy; reject stale `auth_time`, self-approval and reused principals.
4. Sign the canonical, domain-separated Signed Approval Record v1 with an
   Ed25519 key held by an approved KMS/HSM signer. The application must only
   verify against a separately managed trusted public-key registry.
5. Persist approval IDs and one-use nonces. Atomically consume the nonce and
   create exactly one outbox job in the same PostgreSQL transaction.
6. Re-check current membership, role, policy digest, source commit, target
   digest, evidence-chain tip and approval expiry at the execution/release
   boundary. Reject revoked memberships and replayed operations.
7. Prove the flow using disposable PostgreSQL integration tests, concurrent
   duplicate/replay tests, negative identity tests, signer/key-rotation tests,
   and a real interactive human acceptance test.
8. Obtain independent security review before enabling the new path.

## Explicit non-claims

- Offline OIDC and Ed25519 primitives are not a connected approval flow.
- Test fixtures, a CI status, a GitHub comment, an API key, or an LLM response
  are not a human approval.
- This change does not authorize deployment, production execution, Stripe LIVE,
  or customer delivery.
- No OIDC provider, membership, signing key, database secret, or production
  environment was configured by this change.

There is deliberately no `OLA_HUMAN_GATE_ENABLED` override. The block may be
removed only in the same reviewed change that wires the full stateful v1 flow.


The worker and report-delivery guards also reject legacy state already stored
before this interlock was installed. An old `QUEUED` job remains unexecuted,
and a previously `APPROVED` report cannot be retrieved or marked delivered
until the complete Human Gate v1 replaces this block.

The same interlock covers both NINA review endpoints:
`POST /nina-workflow/{run_id}/approve` and
`POST /nina-run/{run_id}/approve`. Their former API-key-only role/second-key
checks are not treated as proof of a human person. The `HumanGate.evaluate`
utility also cannot elevate a caller-provided actor string and boolean to
`VERIFIED`.
