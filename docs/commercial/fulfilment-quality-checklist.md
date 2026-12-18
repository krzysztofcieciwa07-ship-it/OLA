# Internal fulfilment and quality checklist — first OLA review

**Status: internal operating procedure draft. Do not use for customer work until the First-Sale Readiness Gate is cleared.**

## A. Before accepting work

- [ ] Supplier identity and legal ability to invoice verified.
- [ ] VAT / tax treatment verified.
- [ ] Contract and statement of work reviewed and signed.
- [ ] Privacy notice, confidentiality and retention/deletion terms approved.
- [ ] GDPR roles determined; DPA signed if required.
- [ ] Subprocessors and processing locations documented.
- [ ] Customer authority to share all materials confirmed.
- [ ] One workflow, deliverables, scope cap, price and payment terms agreed.
- [ ] Customer data restricted to synthetic or genuinely anonymized material.
- [ ] No credential, personal data, production secret, card data or confidential production log is accepted.
- [ ] Payment received and reconciled if the signed terms require prepayment.

## B. Intake

- [ ] Record signed scope version and acceptance contacts.
- [ ] Record receipt date and file inventory.
- [ ] Record declared source for each file.
- [ ] Calculate checksum where practical.
- [ ] Inspect each file for credentials, secrets and personal information before analysis.
- [ ] Separate source material from customer statements and analyst notes.
- [ ] Record transformations and normalization.
- [ ] Reject unsupported material instead of assuming its source or meaning.

## C. Analysis

- [ ] Confirm workflow start and end boundary.
- [ ] Map systems, actors, tools, decisions and human handoffs.
- [ ] Inventory evidence sources, owners, IDs, timestamps and retention.
- [ ] Build claim-to-evidence matrix.
- [ ] Classify each claim OBSERVED, CUSTOMER_ASSERTED, RECONCILED, NOT_VERIFIED or BLOCKED.
- [ ] Do not use VERIFIED as an overall grade.
- [ ] Do not claim source authenticity without an authoritative basis.
- [ ] Record missing approvals, correlation IDs, results and exception paths.
- [ ] Keep recommendations proportional to the evidence supplied.
- [ ] Do not claim legal or regulatory compliance.

## D. Report QA

- [ ] Every claim has a source reference or is explicitly marked as an assertion.
- [ ] Every "RECONCILED" claim states which records were compared and what the match does not prove.
- [ ] Any transformation is disclosed.
- [ ] All missing or unsupported checks are labelled NOT_VERIFIED or BLOCKED.
- [ ] No customer secret or personal information appears in the report.
- [ ] Limitations and out-of-scope items are prominent.
- [ ] Report version, reviewer and date are present.
- [ ] Second-person factual QA completed where available.
- [ ] PDF/export inspected for layout and accidental data leakage.

## E. Delivery and closeout

- [ ] Deliver through an approved channel.
- [ ] Conduct the agreed 30-minute readout.
- [ ] Record delivery timestamp and recipient.
- [ ] Record acceptance, factual corrections or dispute.
- [ ] Issue final invoice or reconcile payment under the approved terms.
- [ ] Apply contractual retention/deletion deadline.
- [ ] Record whether customer permission exists for a case study or quote; default is no publication.
- [ ] Record actual delivery hours and direct costs.
- [ ] Record outcome as PAID, DELIVERED and ACCEPTED separately.

## Stop conditions

Stop immediately if:
- the customer supplies personal data, credentials, production secrets or confidential production logs;
- the customer expects live execution, an integration, certification or a forensic conclusion;
- the source or meaning of material is ambiguous;
- scope exceeds the signed cap;
- legal, privacy or security prerequisites are not satisfied;
- the analysis would require a capability not supported by the current scope.

No stop condition may be bypassed to preserve a sale.