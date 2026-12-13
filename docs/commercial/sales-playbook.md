# OLA first-customer sales playbook

**Internal draft. No automated outreach or bulk emailing.**

## 1. Narrow ideal customer profile

Start with EU-based B2B software, logistics, manufacturing, insurance or technology-service teams that already operate at least one AI-agent workflow with meaningful business consequences and have an engineering/security or operational owner.

Likely buyer roles:
- CTO / VP Engineering;
- Head of AI / AI Platform;
- Head of Security / Product Security;
- Head of Operations or process owner, where the technical owner is involved;
- GRC or operational-risk lead, where the technical owner is involved.

Do not target companies merely because they use chatbots. The fit is a workflow in which an agent can invoke tools, change a record, trigger a process, or produce a result that must be explainable.

## 2. Current product truth

The initial offer is a human-operated, non-production review of one synthetic or genuinely anonymized evidence package in a format agreed before quotation.

The current OLA repository does not provide generic connectors or turnkey importers for third-party AI vendor traces, arbitrary logs, or customer production systems. Its current evidence API accepts structured JSON records, while the verifier only establishes its implemented structural, integrity and test assertions. A hash chain proves integrity of records inside that chain, not that the source event occurred or that its content is true.

Accordingly:
- Never promise integrations with Vectrix, SAP, TAS, Microsoft, vendor platforms or any customer's live system.
- Never promise source-system identity, third-party execution, or a genuine human approval unless those claims can be independently established by the agreed test.
- A manual mapping/normalization step must be declared in the report and cannot authenticate the original source.
- Run an exact synthetic compatibility rehearsal before issuing a binding statement of work.
- If the required claims or format are unsupported, mark NOT_VERIFIED, narrow the scope or decline the request.

## 3. The single message

**“We review one agreed, structured AI-workflow evidence package and show which specific claims the supplied records support, which are only asserted, and where the evidence chain breaks.”**

Do not position OLA as:
- a complete AI operating system;
- a replacement for LangSmith, Langfuse, an identity provider, or a cloud policy gateway;
- a certified compliance platform;
- a production autonomous-execution service;
- Belgian Peppol invoicing software;
- a general-purpose connector or independent audit of any live third-party platform.

## 4. Qualification scorecard

A lead is qualified only when the discovery record confirms:
1. an existing agent workflow, not just an AI idea;
2. a concrete action or output that matters to the business;
3. a real gap in traceability, approval evidence, replay, or auditability;
4. a buyer who owns the problem or can introduce that owner;
5. a safe synthetic/anonymized example can be supplied;
6. the evidence can be represented in a supported structure without pretending that manual normalization proves the original source;
7. a plausible budget and a route to written approval.

Disqualify or defer where the buyer expects certification, legal advice, a production guarantee, immediate live integration, or handling of unsanitized personal/customer data.

## 5. Discovery call

Keep the first conversation focused:
- What exact workflow is the agent performing?
- Which tools or systems can it affect?
- What does the business consider a successful outcome?
- How are actions, approvals, identities, timestamps and results recorded today?
- What would an auditor, customer or incident responder need to reconstruct?
- Can the team provide a synthetic example in an agreed structured format?
- Would a manual evidence-package review add value, given that OLA does not currently have a generic vendor-log importer?
- Who owns the decision and budget for a small pilot?
- What result would justify paying for a second engagement?

Do not promise a technical result before inspecting the synthetic sample and confirming that its format is supported.

## 6. Sales stages

1. IDENTIFIED — named company and evidence of a relevant agent workflow.
2. QUALIFIED — owner, pain, sample-data route and budget plausibility confirmed.
3. DISCOVERY_HELD — problem and desired outcome recorded.
4. SAMPLE_FIT_CHECK — only a synthetic sample format and feasibility reviewed.
5. SCOPE_SENT — written statement of work and price issued.
6. CONTRACTED — signed agreement and data/security boundary complete.
7. INVOICED — valid invoice issued by the verified supplier.
8. PAID — funds received and reconciled.
9. DELIVERED — the agreed report and readout provided.
10. ACCEPTED — customer acceptance recorded.

Only PAID + DELIVERED + ACCEPTED is a completed commercial outcome. Do not count page views, messages sent, demos, unsigned proposals, test payments or CI runs as revenue.

## 7. First-customer acquisition

Prioritize warm introductions, existing professional relationships, relevant technical communities and carefully researched one-to-one contact. Do not scrape personal addresses or launch a bulk campaign.

### Belgium outbound email rule

The Belgian FPS Economy's public spam FAQ distinguishes generic email addresses held by legal entities (for example info@ or contact@) from personal employee addresses (for example firstname.lastname@). It describes an exception from prior consent for unsolicited commercial email sent to legal-entity addresses, including where the entity is not already a customer. Do not interpret that as permission to contact employees at personal business addresses without consent.

Before any outbound email:
- verify that the recipient is a legal entity and the mailbox is a generic organizational address;
- identify the actual supplier clearly; do not send with a blank or fictitious signature;
- make the commercial purpose and limited nature of the discovery request clear;
- record the source and date of the contact details;
- provide a simple way to object and maintain a suppression record;
- honour any objection immediately;
- seek case-specific legal review where the recipient or address classification is uncertain.

This is an operational rule, not legal advice. Official source: [Belgian FPS Economy — FAQ on spam](https://economie.fgov.be/nl/themas/online/elektronische-handel/spam/veelgestelde-vragen-over-spam).

No outreach is sent by this playbook. The emails in this folder are drafts only.

## 8. Learning loop

After each qualified conversation, record:
- the actual problem in the buyer's words;
- the workflow and evidence they can safely share;
- the outcome they would pay for;
- the objections and competing approach;
- the reason for win, loss, pause or disqualification.

Do not broaden product claims just to improve response rates. Change the offer only when repeated buyer evidence supports the change.
