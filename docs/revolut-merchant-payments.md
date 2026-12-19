# Revolut Merchant API payments — controlled checkout contract

## Status

This integration is implemented on the isolated branch `feat/revolut-merchant-payments-v1` for review and verification. It is not enabled on `main`, has not been merged or deployed, and is not approved for live customer payments. A successful mocked test or branch CI run does not prove a real Merchant API transaction.

The integration uses the **Revolut Merchant API**. It does not use the Revolut Business API or infer payment status from account transactions.

## Routes

- `POST /revolut/checkout` — reserves a tenant-bound OLA order and creates one hosted Merchant API checkout order.
- `GET /revolut/payment-success?order_id=...` — returns coarse OLA status only, including `REFUND_PENDING` and blocked execution while reconciliation is running. The browser redirect is not payment evidence.
- `POST /revolut/webhook` — receives a signed Merchant API webhook and is the only asynchronous route that can move an order into `PAID_PENDING_REVIEW`.

The checkout request requires `X-API-Key`, `Idempotency-Key` (8–128 permitted characters), and JSON containing a non-empty `task`. The amount is not supplied by the browser. The server snapshots the configured amount and currency into the OLA order before calling Revolut.

## Merchant API configuration

Set all secrets through a deployment secret manager or local secret store. Do not commit credentials or signing keys.

- `REVOLUT_ENVIRONMENT=sandbox` — default and intended for initial verification.
- `REVOLUT_MERCHANT_API_KEY` — Merchant API key for the selected environment.
- `REVOLUT_WEBHOOK_ID` — UUID returned when the Merchant API webhook was registered.
- `REVOLUT_WEBHOOK_SECRET` — current webhook signing secret returned by Revolut for that exact webhook ID.
- `REVOLUT_WEBHOOK_SECRET_PREVIOUS` or `REVOLUT_WEBHOOK_SECRETS` — optional overlapping secrets during webhook secret rotation.
A checkout reservation is rejected unless the webhook ID and at least one signing secret are configured. The returned hosted checkout URL is accepted only when its HTTPS origin is the environment-specific Revolut host (`sandbox-checkout.revolut.com` for Sandbox or `checkout.revolut.com` for production), with no URL credentials or non-standard port. Before reserving an order, OLA performs `GET /api/webhooks/{REVOLUT_WEBHOOK_ID}` and verifies the exact `OLA_PUBLIC_BASE_URL/revolut/webhook` target, the documented `ORDER_COMPLETED`, `ORDER_AUTHORISED`, `ORDER_PAYMENT_DECLINED`, `ORDER_PAYMENT_FAILED`, `ORDER_CANCELLED`, and `ORDER_FAILED` subscriptions, and that Revolut's returned `signing_secret` matches one configured active/overlap secret. The Merchant API key therefore needs Orders write/read and Webhooks read permission. OLA does not create webhook registrations automatically: this avoids duplicate registrations and accidental secret replacement.
- `OLA_REVOLUT_AMOUNT_MINOR` — positive integer in the currency's smallest unit; no default price is assumed.
- `OLA_REVOLUT_CURRENCY=EUR` — three-letter ISO currency code.
- `OLA_PUBLIC_BASE_URL` — public HTTPS origin used for the Revolut return URL.
- `REVOLUT_API_SIGNING_REQUIRED=true|false` — in production this must be explicit and must match the setting of the exact API key used.
- `REVOLUT_API_SIGNING_PRIVATE_KEY_PEM` — Ed25519 private key supplied by the secret manager only when the Merchant API key has signing enabled.

`OLA_PUBLIC_BASE_URL` must be the exact public HTTPS origin registered in Revolut; the webhook target is its `/revolut/webhook` path. During deployment, also apply Revolut's current environment-specific webhook IP allowlist at the ingress layer as defence in depth; HMAC verification remains mandatory.

When request signing is enabled, outgoing API requests include `Revolut-Api-Timestamp` and `Revolut-Api-Signature`. The signed message is timestamp + uppercase HTTP method + `/api` path + query string + minified JSON body, with no separators. The signature is Ed25519 and Base64-encoded. Do not send signing headers with an API key that has no signing keys. The implementation uses API version `2026-10-06`.

Live payments are disabled unless `REVOLUT_ENVIRONMENT=production` and `REVOLUT_LIVE_PAYMENTS_ENABLED=true`. These settings are a code-level guard, not approval to go live. Production requires a separately reviewed key, signing mode, webhook registration, merchant configuration, price approval, reconciliation procedure, and deployment authorization.

## Webhook verification and payment state

The webhook endpoint verifies the exact request body bytes against the `Revolut-Request-Timestamp` and `Revolut-Signature` headers. The HMAC-SHA256 message is `v1.{timestamp}.{raw_body}`; the timestamp is Unix milliseconds and must be within 300,000 ms of server time. Multiple `v1` signatures and overlapping secrets are accepted during key rotation.

For a payment order, only `ORDER_COMPLETED` is eligible for payment confirmation. `ORDER_AUTHORISED` is not proof of a captured payment in this automatic-capture flow and is acknowledged without promoting the OLA order to paid. `ORDER_PAYMENT_DECLINED` and `ORDER_PAYMENT_FAILED` describe individual failed attempts; the customer may retry while the order remains `pending`, so OLA does not mark the checkout terminal on those events. `ORDER_CANCELLED` and `ORDER_FAILED` (order expiry) are terminal order outcomes; OLA verifies the authoritative provider state, writes `revolut.payment_terminal` evidence, marks the checkout `CHECKOUT_CANCELLED` or `CHECKOUT_FAILED`, and requires a new `Idempotency-Key` for a new checkout. This is distinct from `ORDER_PAYMENT_DECLINED` and `ORDER_PAYMENT_FAILED`, which describe an individual attempt and return the order to `pending` for retry. For an eligible event, OLA retrieves the order directly from the fixed Merchant API host and checks:

- provider order ID, order type, `completed` state, and automatic capture mode;
- exact amount and currency recorded when OLA reserved the order;
- no outstanding or refunded amount;
- the OLA order reference in `merchant_order_data.reference` and the webhook external reference, when provided;
- OLA order ID, tenant ID, request hash, offer, and product metadata.

The event key is derived from the provider order ID and terminal event type because the Merchant webhook payload does not supply a separate event identifier. A durable unique inbox row and the order state prevent repeated deliveries from recording a second payment. The order and its payment proof are tenant-bound. A failed authoritative lookup returns a retryable failure; an invalid or mismatched order is rejected.

The order progresses through:

- Payment confirmation: `CREATING → CHECKOUT_CREATED → PAYMENT_PROCESSING → PAID_PENDING_REVIEW`
- Terminal provider outcome: `CREATING | CHECKOUT_CREATED | PAYMENT_PROCESSING → CHECKOUT_CANCELLED | CHECKOUT_FAILED`

The `/revolut/checkout` route accepts only tenant-scoped API keys with role `tenant`; execution-approver and report-reviewer keys cannot create paid checkout orders. The requester key is checked again at Human Gate approval and immediately before execution. The payment evidence types are `revolut.checkout_created`, `revolut.payment_confirmed`, `revolut.payment_pending_review`, and `revolut.payment_terminal` (for provider-cancelled/failed orders). They are sealed as privileged server evidence in the OLA evidence chain. A confirmed payment sets `execution_authorized=false`. The existing independent Human Gate still requires a different tenant-scoped `execution_approver`; the worker then re-verifies the payment, checkout evidence, approval, tenant chain, request hash, and current source commit. A payment webhook never dispatches NINA by itself.

### Refunds and payment revalidation

Revolut represents a refund as a separate Merchant order with `type=refund` and `related_order_id` pointing to the original payment order. Refund events are correlated by that immutable provider relationship, never by assuming the refund's optional external reference equals the original OLA order ID. OLA handles `ORDER_COMPLETED`, `ORDER_PAYMENT_DECLINED`, and `ORDER_PAYMENT_FAILED` notifications for refund orders, then retrieves both the refund and original payment from the fixed Merchant API host before changing OLA state.

Each refund's final database transition is serialized under the tenant write lock and locked checkout/refund rows. Merchant API reads and the append-only evidence write finish before that short transition begins; no provider network request is performed while the finalization lock is held. Sibling refund states are re-read under the lock before deciding whether the order may leave `REFUND_PENDING`, so concurrent partial refunds cannot both complete against the same stale sibling snapshot and strand the order. The PostgreSQL contract includes a two-finalizer concurrency regression test.

A refund order must be in a final `completed`, `declined`, or `failed` state. A declined payment attempt is not the same as a terminal order: Revolut can return the order to `pending` so the customer can retry payment on the same order. OLA therefore acknowledges `ORDER_PAYMENT_DECLINED` without closing the checkout; only an authoritative terminal order state is reconciled as cancelled/failed. A non-terminal refund is persisted in the durable inbox as `PENDING`; OLA does not treat an in-progress refund as completed. A refund left in `PROCESSING` by an interrupted finalization is also eligible for recovery. The canonical protected `POST /internal/revolut/reconcile` endpoint reconciles pending refunds and missed payment, refund, and cancellation/failure outcomes (up to 20 orders total per call); `POST /internal/revolut/refunds/reconcile` remains a backward-compatible alias. The existing `scripts/run_paid_order_worker.py` invokes payment/refund reconciliation immediately at startup and every 600 seconds by default (configurable with `OLA_REVOLUT_REFUND_RECONCILE_INTERVAL_SECONDS`, minimum 60 seconds). Continuous mode runs reconciliation in a dedicated background thread, independently of long-running NINA jobs. The endpoint is protected by `X-OLA-Worker-Token` for external/manual invocation. Up to half of each pass is reserved for pending refund inbox rows (maximum ten), with the remaining capacity reserved for missed-webhook discovery.

The reconciler also backfills completed, cancelled, and failed payment orders, plus refund orders, whose webhook was never delivered. It queries the Merchant API `GET /api/orders` over the most recent seven days and matches entries by the exact provider order ID already bound to an OLA checkout. For `type=payment`, it recovers `state=completed` orders into the Human Gate-pending state, and `state=cancelled`/`failed` orders into `CHECKOUT_CANCELLED`/`CHECKOUT_FAILED`, only while the local OLA order is still in a pre-payment state (`CREATING`, `CHECKOUT_CREATED`, or `PAYMENT_PROCESSING`). It retrieves full order detail and writes tenant-bound evidence before closing a terminal order. For `type=refund`, it uses `related_order_id` to locate the original OLA payment and retrieves the full refund detail before processing. The list API is requested with `limit=100` and a JSON `state` filter covering `pending`, `processing`, `authorised`, `completed`, `declined`, `cancelled`, and `failed`; any full page is treated as potentially truncated and split into overlapping `from`/`to` time windows so an inclusive/exclusive boundary cannot create a gap. The newer half is scanned first. Each pass is bounded to 16 list requests and stops splitting when either child window would be shorter than one second. If the request budget is exhausted or a minimum window remains saturated, the orders already observed are still processed, but the scan is marked incomplete and the result is `PARTIAL`/`RETRY_REQUIRED`; it is never promoted to a complete scan. A failed candidate detail lookup is also `RETRY_REQUIRED`. Each automatic pass is limited to five payment/refund orders total: up to two oldest pending refund-inbox rows are processed first, with the remaining capacity reserved for new/missed-webhook discoveries. The protected endpoint accepts up to 20 total (up to ten inbox rows plus the remaining discovery capacity). Refund age is taken from the provider's `created_at` when discovered by backfill, so the 48-hour manual-reconciliation threshold is not reset when a missed webhook is found late. An incomplete scan, candidate retry, or remaining backlog blocks one-shot reconciliation and remains fail-closed at Human Gate/execution.

The worker must use the same database as the API and have `REVOLUT_ENVIRONMENT`, `REVOLUT_MERCHANT_API_KEY`, and the matching optional API-signing settings available. The Merchant API key needs Orders write permission (which also grants Orders read) and Webhooks read permission so OLA can create/read orders and verify the configured webhook. The local-only staging Compose file forwards these settings, defaults to Sandbox, and leaves live payments disabled. Run a single reconciler worker for a database until a distributed reconciliation lease is separately implemented and verified. After 48 hours, overdue refunds are flagged for manual reconciliation and remain fail-closed. The worker integration is implemented on this candidate branch, but no production worker deployment or live scheduler configuration has been verified. A completed refund must be reflected in the original payment's `refunded_amount`. Every final refund is recorded in the durable Revolut inbox and as tenant-scoped privileged evidence. Multiple partial refunds are handled against the provider's cumulative `refunded_amount`; while any correlated refund remains pending or is being recovered, the OLA order remains fenced in `REFUND_PENDING`, and all refund events share the original pre-refund state for safe restoration.

Any positive refunded amount disables further execution. OLA marks the checkout `PARTIALLY_REFUNDED` or `REFUNDED`, clears execution authorization in the stored payment result, and blocks an execution job that is still queued. A failed refund does not invalidate the original payment unless the original order reports a prior successful partial/full refund. If a refund arrives after execution has started or delivery has occurred, OLA records the refund and marks the order for manual reconciliation; it cannot reverse an already-running external action.

The authoritative original payment is re-fetched outside database locks before Human Gate approval and a second time immediately before the short locked approval transaction. The locked Human Gate validation checks the durable refund inbox using the same database transaction and performs no Merchant API request. Worker preflight re-fetches the payment before the execution claim; the claim transaction checks only local state and the durable refund inbox; after the worker claims the job, OLA re-fetches the provider order and performs bounded refund discovery again immediately before NINA execution. No external Merchant API request runs while OLA holds the Human Gate or execution-claim row locks. A reused checkout link is also guarded by a direct `GET /api/orders/{provider_order_id}`; if the payment is already completed, OLA records the payment through the same authoritative webhook processing path and never returns the old checkout URL, even when the payment is older than the seven-day list backfill window. The existing URL is reusable only while the provider order is still `pending`; `processing` and `authorised` block reuse until the payment state settles. A terminal `cancelled` or `failed` provider order requires a new checkout request with a new `Idempotency-Key`. Unknown or unverifiable states fail closed. In addition, the seven-day payment/refund order-list backfill runs before Human Gate approval and both before and after the execution claim. Discovery runs outside database row locks because it can perform network I/O; any incomplete scan, exhausted query budget, candidate lookup failure, or discovered refund fails closed. This closes the missing-webhook gap for the scanned window, but no provider read can prevent a refund initiated immediately after the final check. Live execution therefore still requires the webhook, scheduled reconciler, monitoring, and manual escalation path.

The webhook endpoint caps request bodies at 256 KiB and consumes the stream with a bounded read. HMAC verification, synchronous Merchant API requests, and synchronous SQLAlchemy work are dispatched through Starlette's threadpool so that the ASGI event loop is not blocked.

## Retry and ambiguous creation outcomes

The Merchant API create-order call is not treated as idempotent. OLA reserves the local order first. If the provider call times out or returns an ambiguous result before the provider order ID is durably associated with the OLA order, the same idempotency key is blocked in `CREATING` and requires manual reconciliation. OLA does not issue another provider create call just because the HTTP response was lost. This is intentionally conservative and may require an operator to locate the provider order and reconcile the OLA reservation.

Webhook retries are safe after a durable event record exists. If a webhook fails after one evidence append, a retry deduplicates the same sealed evidence and completes the event. A later execution or report state is not rolled back by a duplicate webhook.

## Database migration

SQLite adds the new columns and unique index through the existing startup migration path. PostgreSQL must be migrated explicitly with the privileged migration credential:

```bash
python scripts/migrate_postgres.py
```

Set `OLA_DATABASE_MIGRATION_URL` only in the migration environment. The API and worker use the least-privileged runtime role and verify the schema; they do not create or alter PostgreSQL tables at runtime. The migration adds the `revolut_events` inbox table, provider-neutral order fields, the unique provider order index, and migration marker `ola_revolut_merchant_v1`.

## Required verification before any production decision

1. Run `python -m compileall -q app scripts tests` and the complete `python -m pytest -q` suite on the exact candidate SHA.
2. Run the real PostgreSQL integration workflow against that exact SHA, including migration and runtime-role checks.
3. Configure a Revolut Sandbox Merchant account, test the exact selected API-key signing mode, register the signed webhook endpoint, and complete a real Sandbox checkout end to end.
4. Verify webhook signature acceptance/rejection, duplicate and out-of-order delivery, amount/currency/order/tenant/hash mismatches, provider API failure and retry, and manual reconciliation after an ambiguous create response.
5. Exercise the complete payment → distinct Human Gate approver → single-attempt worker → independent IGOR verification chain without bypassing the existing controls.
6. Verify current source and release attestations, deployment configuration, TLS, backups, logs/alerts, refund/reconciliation handling, privacy and retention policy, and independent approvals.
7. Only then consider a separately authorized production release. Branch tests, generated code, a Sandbox payment, and a passing webhook test do not independently establish production readiness.

No live customer payment, production deployment, or production GO is claimed by this document.
