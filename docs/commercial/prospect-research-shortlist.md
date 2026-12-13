# Prospect research shortlist — Belgium / EU

**Research date: 14 December 2026.**
**Status: desk research only. No lead, contact, meeting, budget or purchase intent is verified. No outreach has been sent.**

The shortlist is based on public descriptions of deployed agentic workflows. The presence of an AI agent is evidence of a possible use-case fit, not evidence that the organization needs or will buy OLA. Vendor case-study results are vendor-reported unless explicitly noted.

## Product-fit caveat that governs every lead

The current OLA repository does not provide generic connectors or turnkey importers for third-party agent telemetry, arbitrary log formats, or production systems. Its current evidence API accepts structured JSON records, while the verifier establishes only the specific structural, integrity and test assertions implemented for its supported format.

Therefore, the initial offer is **not** an independent audit of a customer's live vendor platform. A first engagement can only be quoted after a synthetic evidence package has passed the compatibility check. Manual normalization must be disclosed and cannot establish the truth or original source of a claimed event. The offer and pilot runbook define this restriction.

## Priority 1 — Transport C. Vermeulen (Belgium, direct SME discovery candidate)

**Public use case:** Vectrix describes an AI workflow that reads emailed transport orders and creates shipments in Transport C. Vermeulen's TAS transport management system. Its customer story reports approximately 6,850 emailed orders per year, order-entry effort reduced from 1.5 FTE to 0.5 FTE, no summer 2026 backlog, and five weeks from pilot to signed go-live. These are Vectrix's published case-study figures, not independently audited OLA evidence.

**Why it is worth a discovery conversation:** The workflow crosses a meaningful action boundary: email intake → document interpretation → customer-agreement rules → shipment creation in TAS, with exceptions sent to staff. This creates a concrete question about what evidence exists for the source order, applied rules, created shipment, duplicate prevention and human handoff.

**Commercial risk:** The deployed solution appears to be working and the customer already has a vendor. There is no public evidence that Transport C. Vermeulen wants an independent audit or has budget for one. The first question must be whether a separate evidence review is useful at all.

**Public contact route:** info@transportvermeulen.be and [official contact page](https://www.transportvermeulen.be/en/contact). Use only this generic corporate channel for any later one-to-one outreach; do not use personal employee addresses without the required consent.

**Sources:** [Vectrix — Transport Vermeulen customer story](https://vectrix.ai/customers/transport-vermeulen); [Transport C. Vermeulen — contact](https://www.transportvermeulen.be/en/contact).

## Priority 2 — Orakel Group (Belgium, direct SME discovery candidate)

**Public use case:** Ixor says it built an AI agent for Orakel that reads quotation requests, looks up or creates customer records in SAP with VAT validation, matches products and variants, saves artwork, creates a draft quote and prepares a draft email. A human checks and sends the email. Ixor reports 60% of quotation emails automatically processed and a 70% reduction in turnaround for those mails. Those are Ixor's published claims, not independently verified measurements.

**Why it may fit:** It is a clear, revenue-adjacent workflow with documented handoffs. The useful discovery question is whether the operator can reconstruct the path from an incoming request through customer lookup, product selection, SAP draft creation, exceptions and human review.

**Commercial risk:** The agent currently prepares drafts; a person remains responsible for sending. It may have a lower external-action risk than a workflow that writes directly to a TMS. The system was implemented by Ixor, so a warm introduction through the implementer may be more credible than a cold approach to the customer.

**Public contact routes:** orakel@orakel.com and [Orakel contact page](https://orakel.com/en-eu/contact); implementer Ixor lists info@ixor.be and [its contact page](https://www.ixor.be/contact). These are generic organization channels; no meeting or introduction is confirmed.

**Sources:** [Ixor — Orakel quotation automation case](https://www.ixor.be/blog-article/orakel-group---start-ai-traject); [Orakel official contact page](https://orakel.com/en-eu/contact); [Ixor official contact page](https://www.ixor.be/contact).

## Priority 3 — Verkooijen Veem NV (Belgium, direct SME discovery candidate)

**Public use case:** A public AdamI case describes Verkooijen Veem's order administration using an AI dashboard to turn emailed PDF orders into ERP-ready orders. The provider reports 50–70 orders per day and estimated processing time falling from 15 to 5 minutes per order. These are provider-published case figures, not independently verified OLA evidence.

**Why it may fit:** The workflow crosses email/PDF intake, AI extraction, employee review/adjustment and ERP export. A useful discovery question is whether an operator can reconstruct the relationship between the original request, extracted fields, human corrections, approved order and ERP export.

**Commercial risk:** The case already describes a review dashboard and an implemented workflow. It does not show a gap in traceability, provenance or approval records, and it does not show any demand for OLA. This is an unqualified hypothesis only.

**Public contact route:** info@verkooijen.be and [official contact page](https://verkooijen.be/en/contact/). This is a generic company mailbox; no message or meeting is confirmed.

**Sources:** [AdamI — Verkooijen Veem order-processing case](https://www.adami.ai/cases/verkooijen-veem-order-processing); [Verkooijen Veem — official contact](https://verkooijen.be/en/contact/).

## Priority 4 — Group Induver (Belgium, insurance use-case discovery)

**Public use case:** Group Induver describes an internal AI team processing workplace-accident files and reports a test across 1,058 files, with 91% fully automatic processing, over 95% accuracy and human handling of doubtful or complex cases. These are the organization's public case-study figures.

**Potential discovery question:** How does the team reconstruct which evidence supported each transition and why exceptions were escalated?

**Risk:** Insurance and accident files can contain highly sensitive personal data. Do not request real case files, production logs or claims. Only a synthetic evidence format can be considered in an initial OLA exercise. The company has an internal AI team and may already have adequate controls.

**Source:** [Group Induver — AI in the insurance sector](https://www.groupinduver.be/en/news/how-we-introduce-artificial-intelligence-the-insurance-sector).

## Priority 5 — Sibelco (Belgium / global, enterprise prospect)

**Public use case:** CROPLAND describes an Order Intake Agent at Sibelco that classifies incoming order-related documents, creates Salesforce cases, analyses attachments and hands low-confidence items to employees. CROPLAND reports accuracy above 95% and approximately 30 minutes of manual work saved per order. The published case says actual SAP order processing is performed by a separate automation; a future phase may extend the agent toward direct ERP actions.

**Potential discovery question:** What evidence links an incoming order document, classification, exception handoff and any downstream ERP action?

**Risk:** Sibelco has more than 5,000 employees and an established AI integrator. This is an enterprise sales cycle, not a likely quick first sale. CROPLAND is the implementer and a possible channel/competitor, not an assumed customer.

**Sources:** [CROPLAND — Sibelco order intake case](https://www.cropland.be/Case/order-intake-sibelco/); [CROPLAND — public order-intake solution](https://www.cropland.be/solutions/order-intake-agent/).

## Low-priority / negative-fit finding — Van Gils Sweet Creations

**Public use case:** Sixth Generation describes an AI-powered order-processing application that receives order emails, extracts customer/product details, presents orders for human review and export, and maintains a complete processing history with traceability and audit capabilities. The provider reports an 80% reduction in processing time.

**Disposition:** Do not prioritize as an initial OLA lead. The published solution already claims capabilities close to the evidence-history proposition being tested. Reconsider only if a buyer directly confirms a material gap that the current provider's audit/traceability functions do not cover.

**Public contact route:** info@van-gils.be and [official contact page](https://van-gils.be/contact/). No outreach is planned.

**Sources:** [Sixth Generation — Van Gils project](https://www.sixthgeneration.io/projects/van-gils); [Van Gils — official contact](https://van-gils.be/contact/).

## Channel / competitor research — not initial customer leads

- **Ixor** — implemented the Orakel case and publicly offers custom software and AI implementation. Potential route to a warm introduction or future assurance partnership; it may also view OLA as overlapping with its delivery work. [Ixor contact](https://www.ixor.be/contact).
- **Vectrix** — agent platform for logistics workflows, including the Transport Vermeulen implementation. Potential partner or competitor, not an assumed buyer. [Vectrix](https://vectrix.ai/).
- **CROPLAND** — AI integrator behind the Sibelco case; it provides ongoing implementation and monitoring. Potential channel or competitor. [CROPLAND](https://www.cropland.be/).
- **Meridiem SRL** — sells AI agents and inbox automation, advertises a free audit and publishes a production case for Gaasch Packaging. Its overlap with OLA's proposed market is significant; treat it as competitor/partner discovery only, not a first-sale customer. [Meridiem inbox management](https://www.meridiem.be/en/solutions/inbox-management).

## Recommended first commercial motion

1. Test the direct-SME hypothesis with **Transport C. Vermeulen** through its generic public company channel, but only with a short discovery message. Ask whether independent evidence of the email-to-TAS action chain is a real problem. Do not imply that OLA already integrates with Vectrix or TAS.
2. Keep **Orakel** as the second direct buyer hypothesis. An approach through Ixor may be more credible, but no introduction is known to exist.
3. Keep **Verkooijen Veem** as a third, lower-confidence direct-SME hypothesis; first establish whether the current dashboard already answers reconstruction and audit questions.
4. Do not spend first-sale effort on enterprise prospects or vendors until the first buyer problem is confirmed.
4. Send no message until the supplier identity and lawful outbound process are complete and the message is explicitly approved.

## Outbound contact rule — Belgium

The Belgian FPS Economy's public spam FAQ distinguishes generic addresses held by legal entities (such as info@ or contact@) from personal employee addresses (such as firstname.lastname@). Its stated exception for legal-entity addresses is not a blanket permission to contact employees at personal addresses. Use only a verified generic corporate channel for any unsolicited one-to-one marketing message, identify the sender clearly, and record and honour any objection. This is an operational rule, not legal advice; confirm the recipient's legal status and current requirements before sending.

Source: [Belgian FPS Economy — FAQ on spam and legal-entity email addresses](https://economie.fgov.be/nl/themas/online/elektronische-handel/spam/veelgestelde-vragen-over-spam).
