# Pilot scope and delivery runbook

**Internal operational draft. Do not use for customer data until the first-sale readiness gate is satisfied.**

## 0. Capability and scope gate — mandatory before quotation

The service is a human-led evidence-readiness and gap assessment, not an automated audit of a customer's live agent.

The current OLA agent verifier is narrow. It expects a specific run lifecycle, six fixed agent roles, tenant-scoped evidence records, a full source commit SHA, a local SQLite evidence store and applicable keyring configuration. The invoice verifier is a separate fixed test flow with a six-record invoice workflow, a hard-coded 21% test VAT rate and a `READY_NOT_SENT` result. Neither is a general-purpose importer for third-party agent telemetry.

Before quoting:
- Confirm that one workflow can be mapped from an interview, system description and synthetic examples.
- Define which sources are customer assertions, which are supplied documents, and which claims (if any) can be independently checked.
- Do not offer automated processing of arbitrary vendor log files, API integrations, live access or source-system verification.
- Do not claim that a valid OLA hash chain authenticates the truth or original source of a customer-supplied event.
- Decide whether OLA's narrow verifier is relevant to the engagement at all. If used, label it as a demonstration of OLA's own evidence format, not a customer's system.
- If the buyer expects certification, live audit, forensic proof or third-party integration, decline or scope that as a separate future product requiring engineering and security review.

## 1. Entry criteria

Accept a pilot only when:
- there is one named business buyer and one accountable technical contact;
- one workflow and its expected outcome are documented;
- the customer confirms its authority to supply the material;
- inputs are limited to synthetic or genuinely anonymized examples and non-sensitive documentation;
- the requested scope fits a human-led readiness assessment;
- legal, invoicing, security, retention and delivery prerequisites are cleared.

Reject or pause requests for live execution, broad platform deployment, certification, unsanitized production logs, credentials, personal data or production access.

## 2. Fixed scope and change control

The initial pilot is limited to:
- one workflow with an agreed start and end boundary;
- one discovery meeting up to 45 minutes;
- up to five non-sensitive documents or synthetic examples;
- one process map;
- one evidence-source inventory;
- one claim-to-evidence matrix with up to 15 material claims;
- one prioritized gap register with up to three recommendations;
- one written findings report;
- one 30-minute readout;
- one factual correction pass for demonstrable errors.

The written scope must also name:
- the business objective and important failure/exception cases;
- the systems and evidence sources described by the customer;
- which materials are provided and their classification;
- the deliverables and explicit exclusions;
- the customer contact and acceptance contact;
- price, taxes, payment terms, and agreed delivery date;
- data handling, retention and deletion terms.

Any extra workflow, document set, integration, technical test, workshop or requested analysis requires a written scope change and price before work continues. Do not absorb unpriced scope creep.

## 3. Intake

1. Receive the signed scope under the approved contract and invoicing process.
2. Confirm that received materials contain no credentials, personal data or production secrets.
3. Record the file inventory, declared source, receipt date and checksum where practical.
4. Distinguish customer statements, supplied source material, analyst interpretation and independently checked facts.
5. Record any transformation or normalization. Do not imply it authenticates the original source.
6. Refuse ambiguous, malformed or unsupported evidence rather than guessing.

## 4. Assessment

1. Conduct one workflow discovery session.
2. Map the declared trigger, actors, tools, decisions, action boundaries, human handoffs and expected outcomes.
3. Inventory the logs, identifiers, timestamps, approval records, result records, retention and incident-reconstruction procedures described by the customer.
4. Identify missing links, provenance fields, control owners and gaps between events.
5. Use synthetic examples only for any demonstration or controlled test.
6. Record exact source SHA, environment, commands and results only when OLA's own narrow verifier is actually run.
7. Do not convert a local or CI result into a claim about a customer's production system.
8. Do not execute customer actions or connect to live customer systems.

## 5. Report labels

- OBSERVED: directly present in the supplied material and accurately described.
- CUSTOMER_ASSERTED: statement from the customer, not independently checked.
- RECONCILED: two or more supplied sources were compared and matched within a defined boundary.
- NOT_VERIFIED: the required source, format, identity, test or independent confirmation is unavailable.
- BLOCKED: a safety, authorization, integrity or scope condition prevented the check.

Reserve VERIFIED for a narrow technical check actually executed by a defined verifier, naming the exact source SHA, input, environment and check. Do not use it as an overall report grade or as a claim about a customer's system.

## 6. Effort budget and delivery planning

Internal planning assumption for this fixed scope: approximately 5–6 hours total.
- preparation and scope confirmation: 30 minutes;
- discovery meeting: up to 45 minutes;
- supplied-material inventory: 45–60 minutes;
- workflow map and claim/evidence matrix: 90–120 minutes;
- gap analysis and report: 90 minutes;
- quality review and 30-minute readout: 45–60 minutes.

These are planning estimates, not guaranteed times or an SLA. If the evidence is incomplete or the work exceeds the agreed cap, stop and request a written change of scope. The delivery date is agreed only after the supplier's capacity and complete inputs are confirmed.

## 7. Deliverables and acceptance

Deliverables:
- one-workflow process map;
- evidence-source inventory;
- claim-to-evidence matrix;
- prioritized gap register with up to three recommendations;
- written findings report;
- one 30-minute readout.

A pilot is complete when the named deliverables have been provided in the agreed format and the customer has had the readout. The report may contain CUSTOMER_ASSERTED, NOT_VERIFIED or BLOCKED findings; a clean result is not a condition of acceptance.

The customer is not buying a guarantee that its system is safe, compliant, correct or production-ready.

## 8. Demonstration boundary

The repository's synthetic CI sample report demonstrates only a fixed OLA test workflow. It is not a customer example, does not demonstrate a live payment or transfer, and must not be presented as independent assurance of a customer's platform.

## 9. Closeout

- Record whether deliverables were accepted or disputed.
- Record payment and delivery evidence in the internal commercial register.
- Apply the retention/deletion terms in the signed agreement.
- Capture permission before publishing any customer name, quote, logo or case study.
- Request a referral or follow-on discussion only after acceptance; do not imply endorsement without written permission.