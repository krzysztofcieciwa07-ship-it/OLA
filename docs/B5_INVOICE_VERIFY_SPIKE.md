# B5 — invoice.verify first pass

This first pass implements only the pinned invoice verification capability and a standalone real-model spike. It does not complete IGOR verification, report approval, document storage, or PostgreSQL end-to-end rollout.

## Pinned task contract

Paid-order worker accepts only a JSON object with exactly these fields:

- service_id: invoice.verify
- service_version: 1.0.0
- invoice_text: non-empty text, maximum 100,000 characters

Unknown services, other versions, missing fields, duplicate JSON keys, extra fields, and malformed JSON are rejected before runner dispatch and before consuming the one-use execution approval.

## Model contract and calculation policy

A real model invocation is mandatory: OLA_LLM_MODE=required, OLA_LLM_PROVIDER=openai or ollama, and OLA_LLM_MODEL explicitly pinned. OpenAI requires OPENAI_API_KEY; Ollama URL must pass the existing endpoint allowlist.

The model returns structured extraction only. OLA recomputes net, VAT, and gross with Decimal; it does not trust model arithmetic. The current policy rounds VAT on each VAT-rate subtotal using ROUND_HALF_UP to two decimals (per_vat_rate_subtotal_half_up). Different invoice/accounting rounding conventions may produce discrepancies; the real-invoice spike must establish whether the policy matches the supplied documents.

Every result includes the input SHA-256, canonical business-result SHA-256, provider/model profile digest, prompt digest, response digest, response reference, unresolved items, discrepancies, recommendation, and payment_action: NONE.

For Ollama responses without a provider-native response ID, the trace labels the response reference as a SHA-256 digest reference and marks response_id_is_provider_native: false. It is not presented as a provider-issued identifier.

BUSINESS_RESULT_READY means the model extraction and deterministic calculation produced a digest-bound object. It does not mean IGOR has verified it, a report has been approved, or the customer may receive it. No payment or delivery action is performed.

## Standalone spike input

Keep the input JSON outside the repository in a protected local directory. Do not commit invoice text or expected invoice values.

Example structure (replace with your own invoice text and expected values):

    {
      "cases": [
        {
          "case_id": "your-reference-01",
          "invoice_text": "PASTE THE REAL INVOICE TEXT HERE",
          "expected": {"currency": "EUR", "net": "100.00", "vat": "21.00", "gross": "121.00"}
        }
      ]
    }

Expected money values must be decimal strings. Supported comparison fields: supplier, invoice_number, currency, issue_date, net, vat, gross, verification_status, recommendation, payment_action.

Run: python scripts/spike_invoice_verify.py --cases /secure/path/invoice-cases.json --output /secure/path/invoice-spike-report.json

The report shows the count read correctly, mismatched fields, model/parse failures, and repeated error fields. It contains invoice and business-result digests but does not copy raw invoice text into the report.

The spike calls business_runtime directly; it does not create an order, access the database, append Evidence, or consume an approval.

## Storage and pilot boundary

The existing paid-order path persists its task text in existing order/outbox fields. Those fields are not an encrypted document store. Therefore use the standalone spike for genuine invoices first. Do not submit sensitive pilot invoices through the persistent paid-order worker until invoice-text storage, access, retention, and deletion controls are explicitly approved.

This first pass leaves Human Gate, approval identity checks, and payment controls unchanged. Manual pilot approval remains outside OLA as specified.
