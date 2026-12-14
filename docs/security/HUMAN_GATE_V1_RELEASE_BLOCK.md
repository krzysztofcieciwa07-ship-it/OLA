# Human Gate v1 — production release block

**Status (2026-12-14): BLOCKED — real human approval is not integrated.**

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

## Implemented foundations on the isolated security branch

The branch `security/ola-human-gate-kms-signer-20261214` now contains:

- the existing bounded OIDC RS256 issuer/audience/JWKS verifier;
- optional step-up verification when a caller explicitly requests it, including
  configured `acr`, required `amr`, fresh `auth_time`, multi-audience
  `azp` checks, and tenant-scoped pseudonymous subject/session fingerprints;
- an AWS KMS Ed25519 adapter that pins a configured key ARN, validates the
  returned public key metadata, signs the canonical approval bytes and verifies
  the returned signature locally.

These are isolated primitives, not a connected Human Gate. No production
OIDC policy, identity-fingerprint secret, AWS KMS key, workload IAM role,
trusted-key rotation registry, tenant-membership record, nonce table, or
approval route integration has been configured. Signer tests use a generated
in-memory KMS test double; they do not prove access to a real AWS account or
KMS key. The adapter rejects canonical messages larger than AWS KMS's 4,096-byte
RAW-message limit.

## Required implementation before removing the block

1. Provision and independently validate the OIDC provider and its exact issuer,
   audience, HTTPS JWKS host allowlist, ACR/AMR policy and short authentication
   age. The verifier foundation exists on the isolated branch, but no production
   IdP configuration is present and approval routes do not call it yet.
2. Resolve `(issuer, subject)` against OLA-owned, tenant-scoped membership
   records. Persist explicit principal IDs, role grants, membership versions,
   revocation state and audit provenance.
3. Wire the optional step-up verifier into every approval and report-release
   route. Require recent `auth_time`, the approved `acr`/`amr` policy and
   the OLA-bound session fingerprint; reject self-approval and reused principals.
4. Provision an approved AWS KMS/HSM Ed25519 key, restricted workload identity,
   key policy, trusted public-key registry, rotation and revocation procedure.
   The isolated KMS adapter exists on the security branch but is not configured
   or called by the approval path.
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

- OIDC subject/step-up verification and an AWS KMS signer adapter now exist as
  isolated foundations on a separate branch; they are not connected to a
  membership registry, approval routes, workers or report delivery.
- Test fixtures, a CI status, a GitHub comment, an API key, or an LLM response
  are not a human approval.
- This change does not authorize deployment, production execution, Stripe LIVE,
  or customer delivery.
- No production OIDC provider policy, identity-fingerprint key, membership,
  AWS KMS key, workload IAM role, trusted-key registry, database secret or
  production environment was configured by this change.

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
