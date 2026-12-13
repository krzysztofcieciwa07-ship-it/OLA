# OLA Execution Evidence Review — paid pilot

**Document status: DRAFT FOR CUSTOMER DISCOVERY — NOT A BINDING OFFER**

## The problem

When an AI agent reports that it completed a task, a team still needs to establish what was requested, which actions were recorded, what evidence supports the result, and which parts cannot be independently checked.

## The pilot

OLA Execution Evidence Review is a one-time, human-operated technical assessment of **one agreed AI-agent workflow**. The purpose is to test whether a supplied, sanitized evidence package supports a defensible, bounded account of that workflow.

The initial pilot is an assessment service using a controlled, non-production test process. It is not a hosted production control plane or unattended monitoring service.

### Current technical boundary — read before quoting

The current OLA repository does **not** provide generic connectors or turnkey importers for third-party agent telemetry, arbitrary log formats, vendor platforms, or customer production systems. Its current evidence API accepts structured JSON records, while the independent verifier only establishes the specific structural, integrity and test assertions implemented for the supported evidence format.

Therefore:
- The pilot starts with a synthetic evidence package in a format agreed in advance and compatible with the current verifier.
- Any manual translation of a customer's example into the OLA record structure must be disclosed in the report. A translation does not authenticate the original source or prove that the claimed event happened.
- OLA's hash chain establishes integrity of the records after they have been accepted into that chain; it does not, by itself, prove source identity, truth of the payload, that a human really approved an action, or that a third-party system performed the action.
- If the buyer requires direct source-system verification, vendor-specific import, production connectors, or cryptographic proof that is not available in the agreed test, the requirement is marked NOT_VERIFIED or excluded. Do not promise it as part of this pilot.

## What the customer receives

- A workflow and evidence map showing the claims, records and gaps reviewed.
- A bounded consistency and integrity review of the agreed structured test evidence.
- Up to three agreed test cases, such as a normal result, incomplete evidence, and a tampered or replayed record, but only where the supplied format and current test harness support them.
- A written findings report with VERIFIED, PARTIAL, NOT_VERIFIED, or BLOCKED labels and prioritized next steps.
- A 30-minute findings readout.

Unsupported evidence formats, missing source records and checks that cannot be run are reported as NOT_VERIFIED; they are not silently treated as passes.

## What is not included

- Production deployment, production monitoring, or live agent execution.
- Generic connectors or integration into customer mailboxes, ERP, CRM, TMS, cloud environments or vendor telemetry.
- Permission to make payments, send messages, create orders, change customer records, or perform any other external side effect.
- A live Stripe checkout, customer tenant provisioning, or an automatic customer-delivery workflow.
- Penetration testing, a formal security certification, legal advice, or a guarantee of GDPR, AI Act, financial-services, or other regulatory compliance.
- Belgian Peppol / EN 16931 invoicing software.
- An exclusive software licence, transfer of exclusive intellectual property, or a service-level agreement.

## Customer inputs

The customer supplies one workflow description, the expected result, and one synthetic or genuinely anonymized evidence package in a format accepted during the pre-engagement compatibility check. The customer confirms that it is authorized to share the material.

The initial pilot does not accept production credentials, API keys, payment card information, personal data, special-category data, or confidential production logs. Pseudonymized data may still identify a person and is not accepted as anonymous.

If the use case cannot be performed without personal or confidential production data, the work stops before data transfer until the parties have reviewed security controls, retention, subprocessors, and the required contractual terms, including a data-processing agreement where applicable.

## Indicative price

**€490 is the working price hypothesis for one pilot of the scope above.** It is not an active checkout price or a binding quotation. The final amount, tax treatment, supplier identity, payment terms and delivery date must appear in a formal written offer after the seller's legal and invoicing status is verified.

No payment link is currently offered through this repository.

## Next step

A short discovery call establishes whether one workflow is suitable. The next step is a compatibility check using a synthetic example only. If the evidence format is unsupported or the buyer requires source verification that OLA cannot perform, do not issue a quotation for that scope.

## Important qualification

The pilot is a limited technical assessment. It does not establish that the current OLA repository is production-ready, and it does not promise that every customer workflow can be verified. Results are limited to the evidence actually supplied and checks actually completed.
