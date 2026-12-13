# OLA Execution Evidence Review — sample report

**Classification: SYNTHETIC CI DEMONSTRATION — NOT A CUSTOMER REPORT**

**Evidence run:** [OLA E2E Gate — workflow run 48982691883](https://github.com/krzysztofcieciwa07-ship-it/OLA/actions/runs/48982691883)  
**Source commit:** `d3a2f13549c71f1ce705530ed4b30c5c191326e7`  
**Evidence date:** 12 December 2026  
**Verifier:** `scripts/verify_business_invoice.py`  
**Test input:** Synthetic invoice `INV-CI-2026-001`, supplier `TEST-SUPPLIER`, EUR.

> This report reproduces a controlled example recorded in GitHub Actions. The identifiers and supplier are test fixtures. No customer invoice, bank transfer, payment, production operation or external customer delivery occurred.

## 1. Executive result

The OLA E2E workflow ran a six-role, deterministic business workflow on a synthetic invoice. A separate verifier independently checked the supplied invoice arithmetic, controlled test policy, agent role/capability evidence, final result and tenant evidence hash chain.

<|>

**Verifier result: `VERIFIED` within the narrow checks listed below.**

This does not mean the business transaction, invoice compliance, agent isolation, or payment was verified. The final workflow state was `READY_NOT_SENT`.

## 2. Synthetic input and expected arithmetic

| Field | Value |
|---|---:|
| Invoice ID | `INV-CI-2026-001` |
| Supplier label | `TEST-SUPPLIER` |
| Currency | EUR |
| Net amount | €1,000.00 |
| Test VAT rate | 21% |
| Recomputed test VAT | €210.00 |
| Recomputed gross | €1,210.00 |

The independent verifier recomputed the arithmetic from the supplied JSON and compared it with the workflow output. The 21% rate is a hard-coded controlled test policy in this verifier; this is not a VAT classification, tax determination or proof of Belgian invoicing compliance.

## 3. Evidence reviewed

The E2E workflow recorded six role-specific evidence records in this order:

1. `codeact`
2. `react`
3. `agentic_rag`
4. `mcp_tool_use`
5. `self_reflection`
6. `multi_agent`

The verifier reported:
- `status = VERIFIED`;
- `evidence_count = 6`;
- `agent_instance_count = 6`;
- `unique_context_count = 6`;
- `execution_boundary = in_process`;
- `verifier_boundary = separate_process`.

The separate verifier recomputed the invoice arithmetic, checked the controlled policy record, confirmed the expected role/capability sequence and final result, checked unique instance/context labels, and validated the tenant evidence hash chain.

## 4. Finding register

| Control / claim | Result | What the evidence supports |
|---|---|---|
| Tenant evidence hash-chain integrity | **VERIFIED** | The six supplied records passed the verifier's chain-integrity check. |
| Producer-bound records | **VERIFIED** | The verifier accepted the record producer bindings under the test key and evidence format. |
| Invoice arithmetic | **VERIFIED** | The verifier independently recomputed €1,000.00 + €210.00 = €1,210.00 for the supplied test input. |
| Controlled policy match | **VERIFIED** | The record matched the fixed 21% test policy used by this verifier. |
| Final test result | **VERIFIED** | The final result matched the expected synthetic invoice result. |
| Role ordering and unique context labels | **VERIFIED** | Six expected role records, unique agent instance labels and unique context digests were present. |
| Agent process isolation | **NOT_VERIFIED** | The execution boundary was explicitly `in_process`; the verifier does not establish isolated agent processes. |
| Real LLM invocation | **NOT_VERIFIED** | The run used deterministic/local execution, not a real LLM call. |
| Live payment or transfer | **NOT_VERIFIED** | The output was `READY_NOT_SENT`; no transfer was initiated or observed. |
| Customer delivery and acceptance | **NOT_VERIFIED** | No customer or delivery channel was involved. |
| Tax / Peppol / EN 16931 compliance | **NOT_VERIFIED** | This was arithmetic against a fixed test policy, not a compliant invoice-production workflow. |
| Production Human Gate | **BLOCKED / PENDING** | This demonstration does not grant human authorization or report-release approval. |

## 5. What happened at the payment boundary

The synthetic workflow returned:
- `payment_decision = APPROVE_FOR_TEST_TRANSFER`;
- `transfer_status = READY_NOT_SENT`.

This is a test decision label only. There was no Stripe LIVE session, no bank transfer, no payment instruction and no settlement evidence. The word “approve” in this fixture must not be interpreted as legal authorization or a real financial control.

## 6. Limitations and risk notes

1. **Execution is not isolated.** The verifier states that isolated or independent agent processes are not established. Separate-process verification is not the same as separate-process agent execution.
2. **The model did not produce the business action.** The workflow used deterministic/local execution. No external model response is evidenced by this run.
3. **Test policy only.** The VAT rate is fixed to 0.21 and the implementation uses floating-point arithmetic and rounding. This is not a production invoice engine.
4. **No production authorization.** The production Human Gate remains fail-closed pending authenticated human identity, authoritative tenant membership/role checks, step-up MFA, external signing and atomic one-use approval consumption.
5. **No completed customer service.** There is no customer, contract, payment, report delivery or acceptance in this test.

## 7. Conclusion for a prospective buyer

This example demonstrates a narrow capability: for a supported synthetic workflow, OLA can record role-specific evidence and a separate verifier can check a bounded set of arithmetic, policy, structure and integrity claims.

It does **not** establish that OLA is a production execution gateway, that agents are isolated, that financial actions are safe, or that regulatory obligations are satisfied.

The appropriate initial commercial offer is therefore a human-led review of one synthetic or genuinely anonymized workflow, with findings restricted to evidence that can actually be checked.

## 8. Reproducibility references

- [E2E workflow run 48982691883](https://github.com/krzysztofcieciwa07-ship-it/OLA/actions/runs/48982691883)
- [Independent invoice verifier](https://github.com/krzysztofcieciwa07-ship-it/OLA/blob/main/scripts/verify_business_invoice.py)
- [Verifier test fixtures and assertions](https://github.com/krzysztofcieciwa07-ship-it/OLA/blob/main/tests/test_evidence_v5_runtime_verifiers.py)
- [Paid-order sandbox and delivery boundary](https://github.com/krzysztofcieciwa07-ship-it/OLA/blob/main/docs/paid-order-human-gate.md)

**Report version:** 0.1  
**Purpose:** Sales demonstration and scope validation only.  
**Status:** Not suitable as a third-party assurance opinion or compliance certificate.
