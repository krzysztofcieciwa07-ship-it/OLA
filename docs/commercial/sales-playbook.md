# OLA first-customer sales playbook

**Internal draft. No automated outreach or bulk emailing.**

## 1. Ideal customer profile

Start with EU-based B2B teams in logistics, manufacturing, insurance, fintech or software that already operate an AI-agent workflow with meaningful business consequences and have an engineering, security or operational owner.

Likely buyer roles:
- CTO / VP Engineering;
- Head of AI / AI Platform;
- Head of Security / Product Security;
- Head of Operations or process owner;
- GRC or operational-risk lead, with a technical owner involved.

Do not target companies merely because they use chatbots. The fit is a workflow in which an agent can invoke tools, change a record, trigger a process or produce an outcome that must be explainable.

## 2. Current product truth

The initial offer is a human-led evidence-readiness assessment, not a technical audit of the buyer's live agent.

The current OLA verifier is limited to OLA-generated records in a specific SQLite store and fixed run schemas. The agent verifier expects a full source commit SHA, a closed lifecycle and six fixed agent-role records; the invoice verifier uses a fixed synthetic invoice flow and a test VAT policy. Neither imports arbitrary vendor logs or proves the truth of third-party actions.

Accordingly:
- Never promise integrations with Vectrix, SAP, TAS, Microsoft, vendor platforms or any customer's live system.
- Never promise source-system identity, third-party execution, a genuine human approval or semantic correctness unless those claims can be independently established by a suitable source and test.
- Distinguish OBSERVED, CUSTOMER_ASSERTED, RECONCILED, NOT_VERIFIED and BLOCKED in the report.
- Use VERIFIED only for a narrow technical check actually executed by a defined verifier.
- Do not present OLA's CI sample report as a customer's report or as evidence that OLA audits the buyer's platform.

## 3. The single message

**“We map one AI-agent workflow and show what evidence is available to reconstruct its steps, where approval and provenance records are missing, and what should be fixed first.”**

Do not position OLA as:
- a complete AI operating system;
- a replacement for LangSmith, Langfuse, an identity provider or a cloud policy gateway;
- a certified compliance platform;
- a production autonomous-execution service;
- Belgian Peppol invoicing software;
- a general-purpose connector, forensic audit or independent validation of a live third-party system.

## 4. Qualification scorecard

A lead is qualified only when the discovery record confirms:
1. an existing agent workflow, not just an AI idea;
2. a concrete action or output that matters to the business;
3. a real gap in traceability, approval evidence, provenance, replay or incident reconstruction;
4. a buyer who owns the problem or can introduce that owner;
5. a safe, synthetic or genuinely anonymized description/sample is available;
6. the buyer accepts that the first service is a human-led readiness assessment and not a production audit;
7. a plausible budget and a route to written approval.

Disqualify or defer where the buyer expects certification, legal advice, production guarantees, immediate integration, or handling of unsanitized personal/customer data.

## 5. Discovery call

Keep the first conversation to 20–25 minutes:
- What exact workflow is the agent involved in?
- Which systems can it affect, and what is the business consequence of an incorrect action?
- What does the business consider a successful outcome?
- How are requests, actions, approvals, timestamps, identities, exceptions and results recorded today?
- Could an operator reconstruct one disputed or failed transaction after the fact?
- What evidence would an incident responder or customer need to see?
- Who owns this problem and budget?
- Would a process/evidence map and prioritized gap register be useful?
- Would the team consider a fixed-scope readiness review at the proposed price, subject to a written scope?

Do not request logs, system access, credentials or sensitive data during the first conversation. Do not promise technical verification before the review boundary is known.

## 6. Sales stages

1. IDENTIFIED — named company and public evidence of a relevant AI workflow.
2. QUALIFIED — owner, pain, sample-data route and budget plausibility confirmed.
3. DISCOVERY_HELD — problem and desired outcome recorded.
4. SCOPE_CONFIRMED — buyer accepts service boundary and non-production data policy.
5. SCOPE_SENT — written statement of work and price issued.
6. CONTRACTED — signed agreement and data/security boundary complete.
7. INVOICED — valid invoice issued by the verified supplier.
8. PAID — funds received and reconciled.
9. DELIVERED — agreed report and readout provided.
10. ACCEPTED — customer acceptance recorded.

Only PAID + DELIVERED + ACCEPTED is a completed commercial outcome. Do not count page views, messages sent, demos, unsigned proposals, test payments or CI runs as revenue.

## 7. First-customer acquisition and Belgian outbound

Prioritize warm introductions, existing professional relationships, relevant technical communities and carefully researched one-to-one contact. Do not scrape personal addresses or launch a bulk campaign.

Belgian FPS Economy guidance states that prior consent is generally required for unsolicited advertising by electronic mail, but describes an exception for addresses held by legal entities. Employee addresses at the company domain are still personal addresses. Before any outbound email:
- verify the recipient is a legal entity and the mailbox is a generic organizational address;
- identify the actual supplier clearly; do not send with a blank or fictitious signature;
- state the reason for contact and the commercial purpose;
- record the source and date of contact details;
- offer a simple objection route and maintain a suppression record;
- honour any objection immediately;
- seek case-specific legal review where recipient or mailbox classification is uncertain.

This is an operational rule, not legal advice. Official source: https://economie.fgov.be/nl/themas/online/elektronische-handel/spam/veelgestelde-vragen-over-spam.

No outreach is sent by this playbook. All email drafts remain drafts until supplier identity and lawful outbound prerequisites are verified.

## 8. Learning loop

After each qualified conversation, record:
- the actual problem in the buyer's words;
- the workflow and consequences of failure;
- evidence sources and current controls;
- the outcome they would pay for;
- objections and competing approaches;
- win, loss, pause or disqualification reason.

Do not broaden product claims just to improve response rates. Change the offer only when repeated buyer evidence supports the change.