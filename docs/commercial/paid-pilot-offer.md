# OLA AI Workflow Evidence Readiness Review — paid pilot

**Document status: DRAFT FOR CUSTOMER DISCOVERY — NOT A BINDING OFFER**

## The problem

A team may have deployed an AI agent into an important business workflow but still lack a clear inventory of what is recorded, what an operator can reconstruct, which approvals are evidenced, and where important claims remain unsupported.

## The pilot

OLA AI Workflow Evidence Readiness Review is a one-time, human-led assessment of **one agreed AI-agent or AI-assisted workflow**. It maps the workflow as described by the customer, inventories the evidence sources and controls the customer says exist, and identifies gaps that make the process difficult to reconstruct.

It is a readiness and gap-assessment service. It is **not** an independent audit of a live third-party system, a technical certification, or proof that the customer's agent performed the actions claimed.

## Fixed scope of the initial pilot

The indicative package includes:
- one workflow, with one clearly agreed start and end boundary;
- one discovery meeting of up to 45 minutes;
- review of up to five non-sensitive documents or synthetic examples supplied by the customer;
- one process map showing declared steps, system boundaries and human handoffs;
- one evidence-source inventory;
- one claim-to-evidence matrix covering up to 15 material claims;
- one gap register with up to three prioritized recommendations;
- one written findings report;
- one 30-minute readout;
- one factual correction pass for demonstrable errors in the report.

Additional workflows, more source material, integrations, technical testing or a second workshop require a separate written scope and price. The service does not promise that any particular customer claim will be verified.

## What the customer receives

The report separates:
- OBSERVED — directly present in supplied material and accurately described;
- CUSTOMER_ASSERTED — stated by the customer but not independently checked;
- RECONCILED — two or more supplied sources compared and matched within a defined boundary;
- NOT_VERIFIED — required source, identity, test or independent confirmation is unavailable;
- BLOCKED — a safety, authorization, integrity or scope condition prevented a check.

The deliverable identifies what an operator can reconstruct, where links are missing, and what should be improved first. Any statement that a log, screenshot, export or control exists is not independently authenticated merely because the customer supplied it.

## Current OLA technical capability — important qualification

The current OLA repository contains narrow verification tools for its own OLA-format evidence records. The agent-runtime verifier expects a specific lifecycle, six fixed role records, a full source commit SHA, tenant evidence records and a local deterministic invocation unless explicitly configured otherwise. It reads a tenant-scoped SQLite evidence store. The invoice demonstration is even narrower: six fixed records, a test invoice payload, a hard-coded 21% test VAT policy, and a final state of `READY_NOT_SENT`.

These tools do **not**:
- import arbitrary customer logs or telemetry from Vectrix, SAP, TAS, LangSmith, Langfuse or other vendors;
- independently authenticate a third-party source system or human identity;
- prove that a logged event actually occurred or that its content is true;
- prove semantic correctness of an AI agent's decisions;
- establish process isolation for the agents in the demonstrated runtime;
- establish production safety, regulatory compliance, or successful customer delivery.

For this first service, the report is prepared through human review of the agreed documentation and synthetic examples. The OLA verifier may only be used as an explicitly labelled demonstration of OLA's own narrow format. It must not be presented as a validator of the customer's system.

## Customer inputs and data boundary

The customer supplies one workflow description, the expected outcome, a list of relevant systems and controls, and synthetic or genuinely anonymized illustrative examples. The customer confirms that it is authorized to share the material.

The initial pilot does not accept production credentials, API keys, payment card information, personal data, special-category data, or confidential production logs. Pseudonymized data may still identify a person and is not accepted as anonymous.

If the use case cannot be assessed without personal or confidential production data, the work stops before data transfer until security controls, retention, subprocessors, contractual roles and the required terms have been reviewed.

## Indicative price and timing

**€490 is the working price hypothesis for the fixed scope above.** It is not an active checkout price or a binding quotation. The final amount, tax treatment, supplier identity, payment terms and delivery date must appear in a formal written offer after the seller's legal and invoicing status and delivery cost are verified.

The internal effort estimate is 5–6 hours for intake, interview, analysis, reporting, quality review and readout. The actual delivery date is agreed in the written scope after capacity and complete inputs are confirmed. There is no standing SLA.

No payment link is currently offered through this repository.

## Next step

A short discovery call determines whether the workflow has a genuine evidence-readiness problem. Before any binding scope or quote, the supplier must confirm that the work can be completed using the permitted inputs and that the expected outcome is within this service boundary.

## Important qualification

The review reports evidence readiness based on supplied material; it does not certify that the customer's system is safe, compliant, correct or production-ready. Findings may be incomplete, partial or not verified.