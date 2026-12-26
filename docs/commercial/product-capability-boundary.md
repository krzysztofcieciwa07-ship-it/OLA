# OLA commercial capability boundary

**Source of truth for customer claims. Last checked: 14 December 2026.**

This note prevents sales material from outrunning the current code.

## Implemented and inspectable

- OLA stores tenant-scoped evidence records with sequence, predecessor hash, record type and payload.
- The evidence verifier independently checks supported hash-chain formats and producer/type bindings.
- The V5 record format authenticates the record ID as part of its HMAC envelope when configured with the relevant keyring.
- The agent-runtime verifier checks a narrow OLA run lifecycle: one start record, six fixed role records in a prescribed order, one end record, source commit binding, task digest, capability labels, invocation metadata and record-chain integrity.
- The invoice verifier checks one narrow deterministic synthetic invoice workflow, fixed 21% test VAT policy, arithmetic, role order, selected test records and a final READY_NOT_SENT state.
- The current code labels agent execution as in_process and the demonstrated model invocation as local deterministic. A separate verifier process does not mean the agents themselves ran in isolated processes.
- The production Human Gate / paid-order delivery path remains fail-closed or unverified for customer use; public live checkout and customer onboarding are not cleared.

## Not implemented or not established for a customer

- Generic import of arbitrary third-party logs, telemetry or traces.
- Turnkey integrations with Vectrix, TAS, SAP, Microsoft, LangSmith, Langfuse, customer mailboxes or production environments.
- Independent authentication of external source systems, end users or human approvers.
- Proof that a customer-supplied event actually occurred or that its content is true.
- Semantic correctness of a model's reasoning or business decision.
- Isolation of the six demonstrated agent roles into separate operating-system processes.
- Live financial execution, production payment reconciliation, or automatic secure report delivery.
- A general compliance certification, legal opinion, or proof of GDPR / AI Act compliance.

## Correct language

Use:
- "human-led evidence-readiness assessment";
- "maps declared workflow steps and available evidence";
- "identifies missing or weak provenance, approval and handoff records";
- "distinguishes supplied source material from customer assertions and analyst interpretation";
- "OLA's own narrow verifier checks OLA-format records within its documented boundary."

Do not use:
- "independently audits your live AI agent";
- "proves the agent did what it said";
- "certifies your AI system";
- "tamper-proof proof of truth";
- "guarantees compliance";
- "integrates with Vectrix / SAP / TAS" unless a separately implemented and verified integration exists.

## Report classification vocabulary

- OBSERVED — a fact directly visible in supplied material, accurately described.
- CUSTOMER_ASSERTED — statement from the customer, not independently checked.
- RECONCILED — two or more supplied sources were compared and matched within a defined boundary.
- NOT_VERIFIED — required source, identity, test or independent confirmation is unavailable.
- BLOCKED — safety, authorization, integrity or scope condition prevented the check.
- VERIFIED — reserve for a specific technical check actually executed by a defined verifier, naming the exact source SHA, input, environment and check. Never use as an overall product/customer-system grade.

## Reopening this boundary

Change this document only when code, tests, CI evidence and an independent review establish a new capability. A marketing statement, planned implementation, green unrelated workflow, or draft PR is not evidence that a capability exists.