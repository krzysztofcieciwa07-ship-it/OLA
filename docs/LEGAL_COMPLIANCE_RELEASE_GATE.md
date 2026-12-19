# OLA DI-OS: EU legal and compliance release gate

Status: DRAFT / NOT LEGAL APPROVAL. This document is a control checklist, not a claim of compliance or a substitute for qualified Belgian/EU legal review. Scope and applicable obligations depend on the deployed use case, customer, provider/deployer roles, processing and jurisdiction.

## Release rule
No production/legal GO solely from this document. Each row requires a named owner, evidence artifact, review date, applicability decision and PASS/FAIL/NOT_APPLICABLE rationale. Unknown = BLOCKED. Do not store personal data or credentials in public CI artifacts.

| Area | Required determination / deliverable | Gate |
| --- | --- | --- |
| AI Act | Inventory actual AI features and intended purposes; classify prohibited/high-risk/transparency obligations and provider/deployer roles; document user-facing AI disclosure where applicable. | BLOCKED until reviewed |
| GDPR | Map personal data, purposes, lawful bases, controller/processor roles, recipients, retention, data-subject rights, subprocessors and transfers. | BLOCKED until reviewed |
| GDPR security | Evidence tenant isolation, least privilege, encryption/key handling, breach response, backups, deletion/retention and access logs. Assess DPIA requirement. | BLOCKED until tested |
| Contracts | Review customer terms, service scope, DPA (where processor), SLA, liability, subprocessors, incident notice and audit rights. | BLOCKED until approved |
| Payments | Verify actual merchant entity, provider contracts, sandbox/live boundaries, taxes/VAT, invoices, refunds, chargebacks and customer-facing disclosures. | BLOCKED until verified |
| Sector rules | Determine whether DORA, NIS2 or sector-specific requirements apply to OLA or a particular customer/use case; do not claim blanket certification. | BLOCKED until assessed |
| IP / supply chain | Audit software and model licences, third-party notices, SBOM, provenance and vulnerability handling. | BLOCKED until evidenced |
| Consumer / website | Determine whether B2B-only or consumer-facing rules apply; review privacy notice, cookie/tracking disclosures, contact details and accessibility obligations. | BLOCKED until assessed |
| Operational release | Exact commit SHA, CI results, security checks, restore drill, rollback, independent Evidence verification and human release authorization. | BLOCKED until PASS |

## Evidence record for each gate
- Control ID, applicability, accountable owner and independent reviewer.
- Exact repository commit SHA, deployment environment, evidence URI/hash and collection timestamp.
- PASS/FAIL/NOT_APPLICABLE with explanation, residual risk, remediation issue and expiry/review date.
- No automatic promotion to PASS from the presence of this checklist or a passing unit test.

## Authoritative starting references (check current law and amendments before sign-off)
- European Commission, AI Act overview: https://<scrubbed-url-domain>/news-and-media/news/ai-act-enters-force-2024-08-01_en
- European Commission, AI transparency obligations: https://<scrubbed-url-domain>/news-and-media/news/safer-and-more-transparent-ai-2026-08-02_en
- EDPB, Guidelines 4/2019 on Data Protection by Design and by Default: https://<scrubbed-url-domain>/system/files/documents/files/file1/edpb_guidelines_201904_dataprotection_by_design_and_by_default_v2.0_en.pdf
- EDPB, Guidelines 07/2020 on controller and processor: https://<scrubbed-url-domain>/our-work-tools/our-documents/guidelines/guidelines-072020-concepts-controller-and-processor-gdpr_en

## Release decision
Legal/compliance status: UNKNOWN / BLOCKED pending applicability review, approved documents and independent evidence. Technical status is assessed separately. Approval requires accountable human sign-off bound to the exact release candidate; it is not inferred from a checklist.