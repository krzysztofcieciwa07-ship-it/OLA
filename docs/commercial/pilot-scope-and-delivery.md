# Pilot scope and delivery runbook

**Internal operational draft. Do not use for customer data until the first-sale readiness gate is satisfied.**

## 0. Evidence-format compatibility gate — mandatory before quotation

The current repository does not include generic vendor-trace connectors or general-purpose importers for arbitrary customer logs. The public evidence API accepts structured JSON records, but a successful API write or a valid local hash chain does not prove that the claimed source event occurred.

Before quoting, create a synthetic sample that matches the exact proposed format and run the current verifier against it.

- Confirm every required field, record type, sequence rule and supported assertion.
- Separate source records from analyst-authored annotations and manually normalized fields.
- Document any transformation from the customer's original example into the OLA structure.
- Do not claim that a transformed record is independently source-authenticated.
- Do not claim actor identity, human approval, third-party execution, or event truth unless the specific claim is independently supported by a source capable of establishing it.
- Do not accept vendor-specific telemetry or a production export as "supported" merely because it can be converted to JSON.
- If the required format or claim is unsupported, mark it NOT_VERIFIED, narrow the scope in writing, or decline the pilot.

The first pilot must be demonstrated end-to-end on disposable synthetic fixtures on the exact source SHA intended for the engagement. A CI run from another SHA is not a substitute.

## 1. Entry criteria

Accept a pilot only when:
- there is one named business buyer and one accountable technical contact;
- the workflow and expected outcome are documented;
- the customer confirms its authority to supply the evidence;
- the sample is synthetic or genuinely anonymized;
- the requested scope fits a non-production, human-operated assessment;
- the evidence-format compatibility gate has passed;
- legal, invoicing, security and retention prerequisites are cleared.

Reject or pause a request for live execution, broad platform deployment, legal certification, unsanitized production logs, credentials, or personal data.

## 2. Scope freeze

The statement of work must name:
- one workflow and its boundary;
- one evidence package and its supported format;
- which fields are original source material, which are customer assertions, and which are analyst-normalized;
- the agreed test cases (maximum three for the initial pilot);
- the checks to be performed and the checks explicitly excluded;
- the customer contact and acceptance contact;
- the deliverables and acceptance method;
- price, taxes, payment terms, and agreed delivery date;
- data handling, retention and deletion terms.

Any extra workflow, data source, integration or test case requires a written scope change before work continues.

## 3. Intake

1. Receive the signed scope and required payment under the approved invoicing process.
2. Confirm that the evidence package contains no credentials, personal data or production secrets.
3. Record the package checksum, file inventory, declared source and receipt date.
4. Preserve the distinction between customer assertions, original supplied records and independently checked facts.
5. Record all normalization or transformation steps.
6. Refuse ambiguous, malformed or unsupported evidence rather than guessing.

## 4. Assessment

1. Map the declared workflow: request, intended actions, recorded actions, result and claimed approvals.
2. Identify missing identifiers, timestamps, provenance fields and gaps between events.
3. Run only the agreed checks that the current code and local test environment demonstrably support.
4. Test tamper/replay behaviour only on a disposable copy of the supplied synthetic evidence.
5. Record the exact source SHA, environment, commands, results and limitations for every executed check.
6. Do not convert a local or CI result into a production claim.
7. Do not execute customer actions or connect to live customer systems.
8. Treat the OLA hash chain as evidence of record integrity within its boundary, not as proof of the truth or original source of the record.

## 5. Report labels

- VERIFIED: the specific claim was directly checked and the result supports it within the stated test boundary.
- PARTIAL: some supporting evidence exists, but material elements are missing or outside the test.
- NOT_VERIFIED: the required source, format, environment, identity or test is unavailable.
- BLOCKED: a safety, authorization, integrity or scope condition prevented the check.

Never label an entire customer system VERIFIED based on a selected sample.

## 6. Deliverables

- workflow/evidence map;
- test register with exact test boundary and observed result;
- findings report with limitations and prioritized recommendations;
- source and evidence checksum manifest, where supported;
- transformations/normalization register, if any;
- one 30-minute findings readout.

No production credentials, raw personal data, or customer secrets are included in the report.

## 7. Acceptance

A pilot is complete when the named deliverables have been provided in the agreed format and the customer has had the readout. The report may contain PARTIAL, NOT_VERIFIED, or BLOCKED findings; a clean result is not a condition of acceptance.

The customer is not buying a guarantee that its system is safe, compliant, or production-ready.

## 8. Demonstration boundary

The repository includes [a synthetic CI sample report](sample-evidence-review-report.md in the same folder) to show the report structure and the limits of the current verifier. It is not a customer example, does not demonstrate a live payment or transfer, and must not be presented as a third-party assurance opinion. Before a paid pilot is accepted, rehearse the agreed scope and report with disposable synthetic data on the exact source SHA intended for the engagement.

## 9. Closeout

- Record whether the deliverables were accepted or disputed.
- Record payment and delivery evidence in the internal commercial register.
- Apply the retention/deletion terms in the signed agreement.
- Capture permission before publishing any customer name, quote, logo or case study.
- Request a referral or follow-on discussion only after acceptance; do not imply endorsement without written permission.
