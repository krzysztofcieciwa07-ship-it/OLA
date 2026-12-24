# OLA Evidence Control Room v1 — Technical Acceptance

**Date:** 2026-12-24  
**Repository:** krzysztofcieciwa07-ship-it/OLA  
**Branch:** feat/ola-evidence-control-room-v1-20261224  
**Tested source commit:** `35df73455f0c2bbcc524a901af2ac6dcf60cee39`  
**Technical acceptance:** **PASS — 10/10 fresh isolated runs across two independent batches**  
**Production:** untouched; no merge or deployment performed.

## Acceptance result

Two separate five-run batches completed on the exact same source commit. The ten Run IDs are unique across both batches. Every run returned the independently expected safe-expression result `391`, six real LLM invocations and six response IDs. NINA, IGOR, replay, and independent full-tenant chain verification all reported `VERIFIED`. Each decision report referenced nine evidence records, all retrieved and exported.

| Batch | Timestamp (UTC) | Required | Passed | Unique IDs | Summary |
|---|---|---:|---:|---|---|
| A | 2026-12-24 01:39:03 | 5 | 5 | yes | `acceptance-summary-134735a3305f47d89a2efa9ff148fb26.json` |
| B | 2026-12-24 01:49:18 | 5 | 5 | yes | `acceptance-summary-34b2e5ef3a0f462aa90dffa16349f150.json` |
| **Total** | | **10** | **10** | **yes** | **PASS** |

All ten runs used source commit `35df73455f0c2bbcc524a901af2ac6dcf60cee39`. In all ten: `Human Gate=REVIEW`, `Execution Allowed=REVIEW`, and `External Actions=NOT_AUTHORIZED`.

### Run IDs

**Batch A**

1. `5574e692-94f5-421e-94b2-ce8b8547f265`
2. `03af81bc-3e02-4bf2-a73a-96a727aed536`
3. `d8238e3f-5324-4de1-9674-ad978a98a337`
4. `5c44f4c9-88ef-4731-82e2-5613bc07f7ca`
5. `a7b23e8c-2fa2-4076-bdd9-7c8e97af98f8`

**Batch B**

1. `bc4b2af1-a6d9-4041-995d-d2c6099238e5`
2. `674ac330-4d57-4e6a-8f98-d4a61f5c0d0d`
3. `3990174d-3fa8-4c51-86e9-345c7a5e6179`
4. `437b1e91-0f9c-4091-8a96-a086f7cc2d8f`
5. `a801942d-808b-465b-a71f-60ae24d8552a`

## Evidence exports

Ten real JSON bundles were created from the ten PASS receipts. Each contains the original nine `payload_json` strings, tenant/run binding, sequence numbers, chain hashes, decision report, provider/model, response IDs, verifier states and Human Gate state.

For every bundle:
- unchanged package: `VERIFIED`;
- payload-mutated copy: `REJECTED`;
- exported file SHA-256: independently recalculated and matched to its verification report;
- evidence records: 9/9.

Machine-readable export manifest digests and complete-file hashes are recorded in `docs/reports/evidence-control-room-v1-acceptance.json`.

**Important trust distinction:** the exported manifest is explicitly `UNSIGNED_CHECKSUM_ONLY`. Its unkeyed SHA-256 detects changes relative to the manifest; it is not a digital signature and does not replace IGOR/HMAC chain verification.

## Network isolation and cleanup

Two separate network proofs were recorded, one for each five-run batch. In both:
- publisher route guard exited with code 0 and removed the default route;
- app and publisher namespaces had no default route;
- TCP egress to `1.1.1.1:443` was `BLOCKED` from both namespaces;
- only the publisher namespace exposed host listener `127.0.0.1:18081`.

After each batch, all `ola-ecr-test` containers, test volumes and test networks were removed. Final host inspection showed production containers `ola-app`, `ola-ollama` and `ola-publisher` healthy. No production files, configuration, database, volumes or secrets were changed.

## UI source parity

The isolated runtime returned HTTP 200 for the tracked HTML, JavaScript module and stylesheet. Exact served-byte SHA-256 proofs:

| Asset | Bytes | SHA-256 |
|---|---:|---|
| `web/index.html` | 6511 | `111ef186a452bbd068193e792222e1b4342de6669b5ff637a9022d0d2f16583e` |
| `web/evidence-control-room.css` | 5776 | `3d149a245be0577f799fadbb99c8a9c39aff18edefd9fe57c302f7b5b7800b9b` |
| `web/evidence-control-room.mjs` | 17942 | `5a3a4a5e9800cdb046c431abbe7ba7821ff998da91c12412522772624b024c3a` |

The preflight also checked content types, no-store, nosniff, no-referrer, same-origin resource policy, root CSP, absence of inline scripts, browser storage/cookie/innerHTML use and external URL references.

## Automated verification

- Node bundle/export tests: 6/6 PASS.
- Python runtime contract tests: 8/8 PASS.
- FastAPI asset, evidence and Human Gate tests: 12/12 PASS.
- Full focused regression set covering LLM timeout, parser-safe task, NINA, IGOR, replay/tamper, evidence API, Human Gate and asset delivery: exit code 0.
- PowerShell parser: PASS.
- Python syntax/AST checks: PASS.
- Compose validation: PASS; six local model blobs verified; no secrets persisted.
- Secret-pattern scan across receipts, bundles and verification reports: 0 matches.

## Remaining limits

- Manual interactive browser acceptance remains open. Browser-extension context was unavailable. Exact asset parity and automated UI/security checks passed, but keyboard-only use, screen-reader announcements, actual click/download and mobile interaction were not manually signed off.
- Agent execution boundary remains `in_process`; independent agent-process isolation is not established.
- The system explicitly labels model outputs as advisory; semantic correctness of every registered capability is not established by a hash chain.
- Human Gate remains `REVIEW/BLOCK`; no external action is authorized.
- Technical acceptance does not prove market demand, revenue, or product-market fit.

## Release decision

- **Runtime and evidence acceptance:** PASS (10/10).
- **Evidence export and tamper controls:** PASS (10/10).
- **Network isolation checks:** PASS (2/2 network proofs).
- **Production release, merge and deployment:** **NOT AUTHORIZED**.

Keep the branch unmerged pending code review and manual browser/accessibility verification. No production cutover was performed.
