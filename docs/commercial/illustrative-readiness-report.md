# Illustrative OLA AI Workflow Evidence Readiness Review

**Classification: FICTIONAL TRAINING EXAMPLE — NOT A CUSTOMER REPORT**

All organization names, workflow details, records and findings below are invented for illustration. No real customer, production system, customer data or external agent was assessed. The example demonstrates the proposed service methodology, not OLA's automated verification capability.

## 1. Executive summary

A fictional Belgian wholesale business, "Northstar Components BV", describes an AI-assisted quotation workflow:

1. A buyer sends a quotation request by email.
2. An AI assistant classifies the request and extracts requested product quantities.
3. The assistant prepares a draft quotation in a fictional CRM.
4. A sales employee reviews the draft and is expected to send it to the buyer.
5. Unclear requests are expected to be escalated to an employee.

**Illustrative conclusion:** the supplied synthetic examples make it possible to describe the intended workflow and link one request identifier to one draft quotation. They do not establish who or what created the CRM record, whether the human review occurred, whether the final quotation was sent, or whether the exception process works in production.

This is a readiness assessment, not an audit or certification of the fictional system.

## 2. Scope

- One workflow: incoming quotation request to draft quotation.
- One fictional business unit.
- One synthetic email, one synthetic CRM draft export, one fictional process note and one fictional exception screenshot.
- No production credentials, live data, system access or live agent execution.
- No legal or regulatory compliance opinion.

## 3. Supplied material register

| ID | Fictional material | Classification | What it can support |
|---|---|---|---|
| S-01 | Synthetic email with request ID Q-104 | OBSERVED | A sample request was represented in the fixture. |
| S-02 | Synthetic CRM draft export with reference Q-104 | OBSERVED | A draft record was represented in the fixture. |
| S-03 | Fictional process note describing automatic extraction | CUSTOMER_ASSERTED | Describes the intended design, not proof of actual execution. |
| S-04 | Synthetic screenshot showing a review button | OBSERVED | Shows a UI state in the fixture, not the identity or action of a real reviewer. |

These classifications apply only to the fictional artifacts in this training example. They do not prove that a real production event occurred.

## 4. Declared workflow map

```text
Buyer email
    |
    v
AI classification and field extraction
    |
    v
CRM draft quotation
    |
    +------> unclear / low-confidence request ----> employee queue
    |
    v
Employee review
    |
    v
Send quotation to buyer
```

The diagram represents the workflow described in the fictional process note. It is not an execution trace.

## 5. Claim-to-evidence matrix

| Claim | Available material | Result | Reason |
|---|---|---|---|
| The example request contains reference Q-104 | S-01 | OBSERVED | Reference is visible in the synthetic email. |
| The draft record carries Q-104 | S-02 | OBSERVED | Same reference is visible in the synthetic CRM export. |
| The email and draft refer to the same intended request | S-01 + S-02 | RECONCILED | The reference matches in these two supplied fixtures; source identity is not authenticated. |
| The AI assistant created the CRM record | S-02 + S-03 | CUSTOMER_ASSERTED | The process note describes automation, but no authenticated actor/event record was supplied. |
| A named employee reviewed the draft | S-04 | NOT_VERIFIED | The screenshot contains no independently authenticated reviewer identity or signed approval event. |
| The quotation was sent to the buyer | None | NOT_VERIFIED | No send event, message ID or recipient-side receipt is included. |
| Low-confidence requests reliably enter the employee queue | S-03 | CUSTOMER_ASSERTED | The process is described, but no synthetic exception-case sequence or test result is supplied. |
| Evidence is retained for the stated period | S-03 | CUSTOMER_ASSERTED | No retention configuration or deletion test was supplied. |

No claim is labelled VERIFIED because this example includes no technical test of a production system by an authoritative source.

## 6. Readiness gaps

### G-01 — Source and event provenance

**Priority:** High  
**Observation:** the request reference appears in both supplied fixtures, but the original email source and the CRM event producer are not authenticated.  
**Risk:** a reviewer cannot independently establish whether the event was produced by the claimed system or transformed before export.  
**Recommendation:** record stable event IDs, source-system identity, export method, collection time and a documented chain of custody. Where appropriate, use authenticated source APIs or signed exports and preserve the original artifact.

### G-02 — Human approval evidence

**Priority:** High  
**Observation:** a review button is visible, but no approval event bound to the exact draft version is supplied.  
**Risk:** the screenshot does not establish who approved what or whether the approved content was the content later sent.  
**Recommendation:** create an approval record bound to the draft version/hash, approver identity, timestamp, decision and subsequent send event.

### G-03 — Final external action evidence

**Priority:** Medium  
**Observation:** no send event or message receipt is present.  
**Risk:** draft creation may be mistaken for successful delivery.  
**Recommendation:** separate "draft created", "human approved", "send requested", "provider accepted" and "recipient delivery" states, with distinct identifiers and outcomes.

### G-04 — Exception-path evidence

**Priority:** Medium  
**Observation:** the process note describes employee escalation but contains no example of a low-confidence request through to human resolution.  
**Risk:** exception handling may be assumed rather than demonstrated.  
**Recommendation:** define a synthetic exception scenario and preserve the reason, queue, owner, response and final disposition.

## 7. Recommended sequence

1. Establish stable request and event correlation IDs across source email, AI processing, CRM draft, human review and send event.
2. Bind human approval to the immutable draft version and record authoritative approver identity.
3. Persist separate evidence for draft creation and final send outcome.
4. Add a synthetic exception test and record its expected and observed outcome.
5. Document event-source authority, export method and retention/deletion rules.

## 8. Limitations

This fictional example:
- does not inspect a live CRM or mailbox;
- does not authenticate source-system logs;
- does not prove a real employee approved the draft;
- does not prove the quotation was sent;
- does not validate AI reasoning or semantic correctness;
- does not establish regulatory compliance, system safety or production readiness;
- does not demonstrate generic connectors or OLA automated analysis of third-party logs.

The OLA repository's own narrow verifier may be discussed separately as a demonstration of OLA-format records only. It must not be used to imply that the fictional CRM or AI workflow has been independently verified.

## 9. Acceptance statement

A real engagement would be complete when the agreed report and readout are delivered. The customer may accept a report that identifies gaps and NOT_VERIFIED claims; a "clean" result is not promised.

**End of fictional training example.**