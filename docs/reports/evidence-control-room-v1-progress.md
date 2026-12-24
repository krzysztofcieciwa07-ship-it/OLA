# OLA Evidence Control Room v1 — Implementation Status

**Date:** 2026-12-24  
**Repository:** krzysztofcieciwa07-ship-it/OLA  
**Branch:** feat/ola-evidence-control-room-v1-20261224  
**Base:** b3221a3e2da00daeb6d22a4c88f9202d9e7585bb  
**Branch head before this implementation batch:** 1b35479a02e4aa68532bc4bc5d22378d612792de  
**Production:** untouched; no merge or deployment authorized.

## Implemented in this batch

1. **Exact evidence API payload**
   - `GET /evidence/{record_id}` returns both existing parsed `payload` and exact stored `payload_json`.
   - Existing authenticated tenant predicate remains unchanged.
   - Regression test verifies exact raw payload, unauthenticated 401, and cross-tenant 404.

2. **Versioned Evidence Control Room UI**
   - Root `/` serves tracked `web/index.html` with restrictive same-origin CSP and no-store/security headers.
   - `/evidence-control-room.mjs` and `/evidence-control-room.css` serve exact tracked files, with 503 on missing assets.
   - HTML has no inline JavaScript; all application logic is same-origin ES module.
   - UI separates CORE READY from SYSTEM ACCEPTANCE and displays NINA, IGOR, replay, policy, Human Gate, execution permission, and external-action authorization.
   - User-provided and returned values are rendered with `textContent`; no `innerHTML`, localStorage, sessionStorage, or cookie access.
   - Requests use same-origin relative URLs with `credentials: omit`; API key is cleared after the run and on pagehide.
   - No automatic request retry is performed.

3. **Evidence bundle and export**
   - Bundle includes run ID, tenant, source commit, provider/model, response IDs, verifier statuses, Human Gate state, decision report, exact `payload_json`, sequence and chain hashes.
   - Export validates exact ID coverage, one tenant, run binding, parsed-vs-raw payload equivalence, valid sequence values (including sequence zero), and hash shape.
   - JSON envelope has a deterministic sorted-key UTF-8 SHA-256 manifest.
   - Manifest explicitly labels itself `UNSIGNED_CHECKSUM_ONLY`; it is not a digital signature and does not replace IGOR/HMAC verification.
   - Download uses Blob, object URL, anchor `download`, and revokes the object URL.
   - Missing or inconsistent evidence blocks export.

## Verification executed

- Node syntax: `node --check web/evidence-control-room.mjs` — PASS.
- Node tests: `node --test tests/ui/evidence-control-room.test.mjs` — 5/5 PASS.
- Python focused integration:
  - `tests/test_evidence_control_room_assets.py`
  - `tests/test_evidence_list.py`
  - `tests/test_human_gate_ui.py`
  — PASS, exit code 0 (12 tests).
- Python regression set:
  - `tests/test_evidence_control_room_smoke_contract.py`
  - `tests/test_ollama_generation_budget.py`
  - `tests/test_agent_runtime.py`
  - `tests/test_nina_run_endpoint_contract.py`
  - `tests/test_igor_independent_evidence.py`
  - `tests/test_independent_verifier_tamper.py`
  - `tests/test_human_gate_ui.py`
  - `tests/test_evidence_list.py`
  - `tests/test_evidence_control_room_assets.py`
  — PASS, exit code 0.
- Test output includes the expected negative IGOR verifier result `record hash mismatch / BLOCK` for the deliberate tamper case; the enclosing tests pass.
- Exact API raw-payload test was first observed RED (`KeyError: payload_json`), then GREEN after the field was added.

## Outstanding acceptance gates

- No successful fresh six-of-six real Ollama NINA run has yet been confirmed after the timeout/task-format correction. Earlier preflight receipts remain BLOCKED and are not counted as passes.
- Five distinct fresh runs for final acceptance remain outstanding.
- The UI has not yet been manually exercised in a browser for keyboard-only use, mobile layout, and an actual downloaded file.
- A downloaded checksum manifest is unkeyed; independent offline HMAC verification is not part of this stage.
- The current execution boundary remains in-process; this stage does not claim independent agent-process isolation or semantic correctness.
- Full-system acceptance, production cutover, merge, and deployment remain unauthorized.

## Release posture

**Current technical sub-scope:** API payload preservation, same-origin panel delivery, and evidence-bundle logic are implemented and covered by passing tests.

**Overall Evidence Control Room v1:** IN PROGRESS / NOT ACCEPTED. Do not mark production-ready. Continue with a fresh isolated NINA preflight, five-run acceptance, manual browser/accessibility verification, and a reviewable PASS/NO-GO report.


## 2026-12-24 — final acceptance update

The runtime and evidence acceptance now includes **two independent batches of five fresh runs**, for **10/10 unique PASS results** on source commit `35df73455f0c2bbcc524a901af2ac6dcf60cee39`. All ten runs recorded result 391, six Ollama invocations and six response IDs, NINA/IGOR/replay VERIFIED, independent chain VERIFIED and nine evidence records. Human Gate remained REVIEW and external actions remained NOT_AUTHORIZED.

Ten evidence JSON bundles and ten verification reports were created. Every unchanged bundle verified; every deliberately modified copy was rejected; all exported file hashes matched their reports. Secret-pattern scan returned zero matches.

Two network proofs independently recorded route-guard exit 0, no default routes, and blocked TCP egress to 1.1.1.1:443 from both app and publisher namespaces. Test containers, volumes and networks were removed. Production containers remained healthy; production was not modified.

The machine-readable 10-run record is in `docs/reports/evidence-control-room-v1-acceptance.json`; the full report is `docs/reports/evidence-control-room-v1-acceptance.md`.

**Remaining release gates:** manual interactive browser/keyboard/screen-reader/mobile acceptance, code review, and a separate human release decision. This technical PASS does not authorize merge or production deployment. The exported SHA-256 manifests are unsigned checksums, not digital signatures. Agent process isolation and semantic correctness of every capability remain unestablished.
