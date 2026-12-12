# Paid order Human Gate and execution dispatch — sandbox contract

## Scope and boundary

This flow applies only to Stripe **test-mode** checkout. It includes an order-bound Human Gate, a durable outbox, and a single-attempt worker that runs the existing NINA → IGOR path with a fixed `safe_expression` capability. SQLite remains the local default; PostgreSQL support for the evidence chain, Human Gate, and outbox uses transaction-scoped advisory locks and row locks. This code path still requires a successful real-PostgreSQL CI run before production use. It does **not** enable Stripe LIVE, production execution, public customer data intake, report delivery, or Ed25519/external attestation.

## State progression

- Checkout/payment: `CREATING → CHECKOUT_CREATED → PAYMENT_PROCESSING → PAID_PENDING_REVIEW`
- Human Gate: `PAID_PENDING_REVIEW → APPROVED_FOR_EXECUTION`
- Execution outbox: `QUEUED → RUNNING → EXECUTED_REVIEW_REQUIRED | EXECUTED_BLOCKED | FAILED | INTERRUPTED | BLOCKED`

Approval writes the hash-chained `human.revenue_execution_approval` record, updates the order-control row, and creates exactly one `checkout_execution_jobs` outbox row **in the same database transaction**. SQLite uses `BEGIN IMMEDIATE`; PostgreSQL takes a tenant advisory transaction lock and locks the order/control rows. The outbox stores the exact task and the approval-record hash. The job is unique per order.

A trusted worker claims a queued job using SQLite `BEGIN IMMEDIATE` or a PostgreSQL `SELECT FOR UPDATE` job-row lock followed by the tenant advisory lock. It verifies the complete tenant evidence chain and exact Human Gate record, confirms the current build source matches the approval source, and writes `revenue.execution_started` before invoking NINA. The paid-order worker is constrained to `safe_expression`; it does not accept customer-selected tools. Provenance and decision-candidate evidence records carry the order and execution-job IDs.

The existing NINA execution pipeline produces a decision report, and IGOR independently verifies the runtime evidence. `EXECUTED_REVIEW_REQUIRED` is only assigned when NINA, IGOR, provenance, and replay all return `VERIFIED`. Other outcomes are `EXECUTED_BLOCKED` or `FAILED`. The current paid-order worker intentionally requests only `safe_expression`; in the verified local test run the invocation type is `local_deterministic_model` and `real_llm_invoked` is false. Therefore this is proof of the controlled NINA/IGOR runtime path, **not** proof of an external/real LLM call. Even a successful execution returns `customer_delivery: NOT_DELIVERED`; the report still requires a separate release/review/delivery path.

## At-most-once and recovery

The worker has a single attempt per outbox job. It never automatically replays a job after `FAILED`, `INTERRUPTED`, `BLOCKED`, or a lost claim. A `RUNNING` job older than 900 seconds is marked `INTERRUPTED` with a trusted evidence record. This is intentionally **at-most-once**, not an exactly-once guarantee for an external LLM provider: a crash after provider execution but before durable completion is ambiguous and requires manual reconciliation. No second NINA run is started automatically.

This is safer than blind retries but does not yet provide automated recovery of an ambiguous execution. A future retry must be a separately reviewed, new authorization bound to a new execution attempt and an independently confirmed absence of completed side effects.

## Worker operation

The local staging Compose file starts `ola-paid-order-worker` alongside the API. The SQLite profile mounts the same disposable volume. For PostgreSQL, set `OLA_DATABASE_URL` for the API and worker, run `scripts/migrate_postgres.py` first with the separate `OLA_DATABASE_MIGRATION_URL`, and grant the runtime role only the required DML privileges. The worker polls every five seconds and marks jobs older than 900 seconds as interrupted rather than replaying them. See `docs/postgres-runtime.md` for role and migration details.

To run one batch manually inside the application environment:

```bash
python scripts/run_paid_order_worker.py --once
```

To run continuously:

```bash
python scripts/run_paid_order_worker.py --poll-seconds 5 --stale-after-seconds 900
```

The internal HTTP adapter `POST /internal/checkout-execution/{job_id}/run` additionally requires `X-OLA-Worker-Token`. It is disabled unless `OLA_EXECUTION_WORKER_TOKEN` is configured with at least 32 characters. The bundled staging worker calls the service locally from the worker container and does not expose this secret through the API.

## Verification boundary

SQLite uses `BEGIN IMMEDIATE`; PostgreSQL uses transaction-scoped tenant advisory locks and row-level locks. Real PostgreSQL behavior is covered by `tests/test_postgres_integration.py` and `.github/workflows/paid-order-postgres.yml`; this environment did not have a PostgreSQL server, so that integration test was not run locally. Evidence is SHA-256 hash-chained by the OLA runtime, not an external signature. API-key separation is not SSO/MFA. Public TLS/DNS, production source/image attestation, offsite backup/restore, SLO/latency/load behaviour, customer data retention, final report release and secure delivery, Stripe LIVE, and production deployment are still unverified and remain blocked.


## Public payment redirect privacy boundary

`GET /payment-success` is a public Stripe return URL. It returns only coarse payment/execution/delivery status and the next gate. It MUST NOT return the submitted task, report body, run identifier, evidence identifiers or hashes, approval identifiers, or execution-job identifiers. Possession of a Stripe Checkout Session ID is not authorization to read OLA customer evidence.

An authenticated tenant operator obtains the current evidence-chain tip from `GET /evidence/tip` using `X-API-Key`. This endpoint returns only `{tip_hash, record_count}`. Detailed evidence retrieval continues to require tenant authentication.

This status redirect is not a customer report-delivery mechanism. Reports remain internal and `customer_delivery=NOT_DELIVERED` until a separately authenticated reviewer and a protected delivery channel are implemented and verified.


## Signed Human Gate v1 — implementation candidate (2026-12-05)

**State: IMPLEMENTATION CANDIDATE / EXACT-SHA CI PENDING / PRODUCTION NOT AUTHORIZED.**

The current integration candidate adds a separate signed-approval path. The legacy API-key-only approval path remains fail-closed and is not an alternate authorization route.

### Approval boundary

1. The operator obtains a fresh OIDC step-up ID token from the configured identity provider. The backend verifies issuer, audience, signature, `auth_time`, `acr`, `amr`, session binding and tenant mapping.
2. OLA resolves the OIDC issuer/subject fingerprint against its tenant-scoped `human_gate_memberships` registry. The reviewer must be active, hold `execution_approver`, have the current membership version, and differ from the requester.
3. The challenge binds the exact order/task digest, payment evidence, requester/reviewer, tenant, evidence-chain tip, source commit, policy version, expiry and nonce.
- The OIDC reviewer principal is persisted in `checkout_order_controls.signed_approval_principal_id`, a nullable field with no API-key foreign key. The legacy `approver_id` field remains separate; the signed worker never requires the human reviewer to have an `ApiKey` record. The requester remains bound to the technical credential that created the paid order.

4. The challenge's canonical signing input is passed to an external approved Ed25519 signer. OLA receives the signed envelope and verifies it using configured public keys only. OLA must never hold the signer's private key.
5. The envelope is stored with the order control and correlated to approval evidence. The worker re-checks membership, version, signature, digest, source, policy, evidence tip and expiry under tenant locks.
6. The worker consumes the nonce in the same PostgreSQL transaction as the durable job claim. Duplicate/replayed nonce must fail closed; an ambiguous worker outcome is reconciled, not silently retried.

### Model A — Vantage advisory binding

When `OLA_VANTAGE_ADVISORY_ENABLED=true`, preparing the execution challenge first evaluates the order task through the Vantage Model A `POST /v1/evaluate` API. The OLA adapter requires:

- exact HTTPS `/v1/evaluate` URL and an explicit host allowlist;
- a service bearer credential held only by OLA;
- an operator-pinned full Vantage source commit;
- a bounded timeout, redirects disabled, and environment proxies disabled;
- an exact task SHA-256 match and `effect_authorization=NONE` in the response.

OLA appends one `afe.vantage_decision` record to its existing V4 tenant chain, bound to the exact order ID and request hash. The raw task text is sent to the configured Vantage service but is **not copied into the AFE Evidence payload**. Concurrent challenge requests serialize on the tenant Evidence lock and reuse the existing order-bound assessment.

The signed challenge includes the AFE Evidence record ID, sequence and hash. The operator workbench displays the advisory result next to the signed approval payload. The worker independently verifies the referenced OLA Evidence record and its order/task binding immediately before execution.

The Human Gate challenge also returns a bounded text-only preview of the exact task submitted for approval, its byte length and its SHA-256 digest. The operator workbench displays this preview beside the signed payload and advisory. The preview is limited to 32 KiB and is not written to Evidence by this adapter. No original PDF preview or extracted invoice-field preview exists yet; those must be added before an invoice-verification task can be approved.

Decision semantics:
- `BLOCK`: OLA does not issue an execution-approval challenge.
- `HUMAN_APPROVAL`: the normal OLA signed Human Gate remains mandatory.
- `ALLOW`: the normal OLA signed Human Gate remains mandatory; Vantage ALLOW is **not** an execution permit.

Trust boundary: OLA validates the HTTPS/bearer transport, response shape, task digest and the Vantage-reported commit against the configured pin. The Vantage response is not independently Ed25519-signed; actual runtime/image attestation, semantic correctness of the heuristic verdict, original source authenticity and sandbox isolation remain **UNVERIFIED**. The adapter is additionally restricted to one explicitly configured OLA tenant because the current Vantage runtime's memory is not tenant-isolated. Do not configure multiple tenant IDs or use this shared instance for production customer data. The Vantage synthetic stability score is not proof of sandbox containment. Vantage remains an advisory risk-signal producer, not an execution authority.

Required OLA environment for the integrated staging lane:
- `OLA_VANTAGE_ADVISORY_ENABLED=true`
- `OLA_VANTAGE_EVALUATION_URL=https://<allowlisted-host>/v1/evaluate`
- `OLA_VANTAGE_API_TOKEN` (secret-manager value; never commit or log)
- `OLA_VANTAGE_EXPECTED_COMMIT` (full 40-character Vantage runtime commit)
- `OLA_VANTAGE_ALLOWED_HOSTS` (comma-separated exact hostnames)
- `OLA_VANTAGE_ALLOWED_TENANT_ID` (one canonical tenant UUID; this shared Vantage runtime is not multi-tenant isolated)
- `OLA_VANTAGE_DATA_TRANSFER_APPROVED=true` (explicit operator approval to send task text to Vantage)
- `OLA_VANTAGE_TIMEOUT_SECONDS` (0.1–15; default 5)

If advisory mode is enabled but any setting is missing or invalid, the challenge fails closed. If advisory mode is disabled, the challenge reports `NOT_CONFIGURED`; that is not evidence that Model A was integrated or passed.

### Operator workbench

- `GET /human-gate` serves the same-origin review workbench.
- The workbench displays the challenge packet and canonical signing input, then accepts an envelope returned by the external signer.
- The OIDC token is held only in page memory and is cleared on page exit. No token, private key or signing secret is written to browser storage.
- The workbench does not create signatures and does not execute the order. The API only accepts the signed envelope; the durable worker remains the execution boundary.

### Required operator configuration before staging

- Configure OIDC issuer, audience/client, JWKS endpoint allowlist, and step-up policy requiring the expected `acr`/`amr` with a fresh `auth_time`.
  - `OLA_APPROVAL_OIDC_ISSUER`, `OLA_APPROVAL_OIDC_AUDIENCE`, `OLA_APPROVAL_OIDC_JWKS_URL`, `OLA_APPROVAL_OIDC_JWKS_HOST_ALLOWLIST` (comma-separated exact HTTPS hosts), and optional `OLA_APPROVAL_OIDC_TENANT_CLAIM` (default `ola_tenant_id`).
  - `OLA_APPROVAL_REQUIRED_ACR` and `OLA_APPROVAL_REQUIRED_AMR` (comma-separated AMR values) define the required step-up level. When the OIDC token contains multiple `aud` values, `azp` is mandatory and must equal `OLA_APPROVAL_OIDC_AUDIENCE`; any present `azp` must match that client.
  - `OLA_APPROVAL_POLICY_VERSION` and `OLA_APPROVAL_POLICY_SHA256` bind the approved policy document; SHA-256 must be 64 lowercase hex characters.

- Set `OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON` to a JSON object mapping up to 16 key IDs (`[A-Za-z0-9._:-]`, 1–128 chars) to canonical unpadded Base64url Ed25519 public keys (exactly 32 decoded bytes). Keep private keys only in an independently controlled KMS/HSM or offline signer; the backend accepts public keys only. Set `OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON` to a second JSON object with the exact same key IDs mapped to canonical OLA `HumanGateMembership.id` UUIDs. Each public key ID must map to exactly one reviewer principal; duplicate public-key bytes under different key IDs are rejected. Duplicate JSON object keys in either registry are rejected rather than silently overwritten. Use separately controlled reviewer-specific keys (including KMS/HSM IAM policies) and do not share/alias one signing key across principals.
- Provision `OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_B64` (canonical unpadded Base64url, at least 32 decoded bytes) and `OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID` through the secret manager; never commit either value.
- Apply the schema using the approved migration role in disposable staging. Grant the runtime role SELECT-only on `human_gate_memberships` and `ola_evidence_chain_modes`; grant SELECT/INSERT-only on `human_gate_approval_nonce_ledger` and `evidence_records`. Do not grant UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER on these protected tables, ownership, schema CREATE, or RLS bypass. PostgreSQL statement-level triggers also reject owner-level `TRUNCATE` against the Human Gate ledgers. The runtime verifier checks these effective grants, inherited ownership/BYPASSRLS memberships, and dangerous role attributes (`SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, `REPLICATION`).
- Provision the active tenant membership out-of-band with a versioned `execution_approver` role. Membership mutation must use the same tenant advisory lock as worker verification. Every UPDATE must strictly increase `membership_version`; principal identity fields are immutable, and physical DELETE is prohibited. Revoke with `active=false`, `revoked_at` set and a version increment; reactivation requires another increment, so old signed approvals never become valid again.
- **Requester principal-ID mapping is intentionally strict:** for each paid-order requester, the `human_gate_memberships.id` UUID must equal the existing requester's `api_keys.id` UUID. The paid order stores that technical principal in `checkout_order_controls.requester_id`; both signed approval challenge and acceptance load the membership by that ID and require the matching tenant API-key row. Provision the requester membership with the existing API-key UUID, the exact OIDC issuer/subject fingerprint and role `requester`. A separately generated membership UUID will fail closed with 403; do not create a second API key to work around it. Execution approvers and report reviewers use their own distinct membership UUIDs, must have roles `execution_approver` / `report_reviewer`, and do not need API-key rows. The Ed25519 key-principal registry maps each signing key to that reviewer membership UUID.
- The repository approval-policy workflow requires the `HUMAN_GATE_GOVERNANCE_TOKEN` environment secret in the protected `human-gate-governance` environment. Use a fine-grained token restricted to this repository with `Administration: read` only; do not use a personal broad-scope token. The workflow fails closed when the secret is missing, never falls back to `GITHUB_TOKEN`, checks out only the trusted base SHA, and does not execute PR-head code. The token is passed only to the pinned `actions/github-script` step and its value is never logged.

### Required acceptance evidence

- Exact-SHA Python and PostgreSQL 17 CI on the integrated candidate.
- Negative tests for expired/weak OIDC step-up, missing/wrong audience, wrong issuer/tenant/session, inactive or revoked membership, changed membership version, requester self-approval, modified payload/digest/tip/source/policy, invalid key/signature, expired approval, nonce replay, concurrent worker claim and oversized HTTP body.
- Disposable staging rehearsal with the external signer and a complete `run.start → run.end` lifecycle, independent evidence verification and recovery/reconciliation record.
- Independent authorized CODEOWNER review and enforced `main` ruleset before merge.
- No production migration, grant, payment or customer execution until a separately approved release gate.

The code in the integration PR is not proof that OIDC, signer keys, database grants, staging or production have been configured. Missing configuration remains BLOCKED, never implicitly PASS.
