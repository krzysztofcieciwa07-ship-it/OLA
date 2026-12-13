# OLA AI Workflow Evidence Readiness Review — paid pilot

**Document status: DRAFT FOR CUSTOMER DISCOVERY — NOT A BINDING OFFER**

## The problem

A team may have deployed an AI agent into a consequential workflow but still lack a clear inventory of what is recorded, what a reviewer can reconstruct, which approvals are evidenced, and where important claims remain unsupported.

## The pilot

OLA AI Workflow Evidence Readiness Review is a one-time, human-led assessment of **one agreed AI-agent workflow**. It maps the workflow as described by the customer, inventories the evidence sources and controls the customer says exist, and identifies gaps that prevent a reviewer from reconstructing the process.

This is a readiness and gap-assessment service. It is **not** an independent audit of a live third-party system, a technical certification, or proof that the customer's agent performed the actions claimed.

## What the customer receives

- A one-page process map for one workflow, based on the discovery session and customer-provided documentation.
- An evidence-source inventory: what is recorded, where it is held, who controls it, and how long it is retained, based on the information supplied.
- A claim-to-evidence matrix distinguishing direct source material, customer assertions, analyst interpretation and missing evidence.
- A gap register covering identity, timestamps, action/result linkage, approval/handoff, provenance, replay/tamper detection, retention and incident reconstruction.
- Up to three prioritized recommendations and a short remediation sequence.
- A findings report and a 30-minute readout.

All customer-specific conclusions are limited to the information supplied and the checks actually performed. A statement that a log, screenshot, export or control exists is not independently authenticated merely because the customer supplied it.

## Current OLA technical capability — important qualification

The current OLA repository contains narrow verification tools for its own OLA-format evidence records. The agent-runtime verifier expects a specific lifecycle, six fixed role records, a full source commit SHA, tenant evidence records and a local deterministic invocation unless explicitly configured otherwise. It requires a local SQLite evidence store and the applicable verifier keyring. It checks record integrity, structure, role/capability labels and selected result bindings.

The invoice demonstration is even narrower: six fixed records, a test invoice payload, a hard-coded 21% test VAT policy, and a final state of `READY_NOT_SENT`.

These tools do **not**:
- import arbitrary customer logs or telemetry from Vectrix, SAP, TAS, LangSmith, Langfuse or other vendors;
- independently authenticate a third-party source system or human identity;
- prove that a logged event actually occurred or that its content is true;
- prove semantic correctness of an AI agent's decisions;
- establish process isolation for the agents in the demonstrated runtime;
- establish production safety, regulatory compliance, or successful customer delivery.

For this first service, the report is prepared through human review of the agreed documentation and synthetic examples. The OLA verifier may only be used as an explicitly labelled demonstration of OLA's own narrow format. It must not be presented as a validator of the customer's system.

## What is not included

- Production deployment, monitoring, live agent execution or live integrations.
- Generic connectors or importers for third-party logs.
- Source-system attestation, forensic certification or proof of the truth of customer-supplied records.
- Permission to make payments, send messages, create orders, change customer records, or perform any external side effect.
- A compliance certification, legal advice, penetration test, formal security audit, or guarantee of GDPR, AI Act, financial-services or other regulatory compliance.
- Belgian Peppol / EN 16931 invoicing software.
- An exclusive software licence, transfer of exclusive intellectual property, or service-level agreement.

## Customer inputs and data boundary

The customer supplies one workflow description, the expected outcome, a list of relevant systems and controls, and synthetic or genuinely anonymized illustrative examples. The customer confirms that it is authorized to share the material.

The initial pilot does not accept production credentials, API keys, payment card information, personal data, special-category data, or confidential production logs. Pseudonymized data may still identify a person and is not accepted as anonymous.

If the use case cannot be assessed without personal or confidential production data, the work stops before data transfer until security controls, retention, subprocessors, contractual roles and the required terms have been reviewed.

## Indicative price

**€490 is the working price hypothesis for one bounded review of the scope above.** It is not an active checkout price or a binding quotation. The final amount, tax treatment, supplier identity, payment terms and delivery date must appear in a formal written offer after the seller's legal and invoicing status is verified and the delivery cost has been measured.

No payment link is currently offered through this repository.

## Next step

A short discovery call determines whether the workflow has a genuine evidence-readiness problem. Before any binding scope or quote, the supplier must confirm that the work can be completed using the permitted inputs and that the expected outcome is within this service boundary.

## Important qualification

The review reports the state of evidence readiness based on supplied material; it does not certify that the customer's system is safe, compliant, correct or production-ready. Findings may be incomplete, partial or not verified.