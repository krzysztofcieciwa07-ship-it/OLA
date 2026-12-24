# OLA Evidence Control Room v1 — Technical Acceptance

Date: 2026-12-24
Repository: krzysztofcieciwa07-ship-it/OLA
Branch: feat/ola-evidence-control-room-v1-20261224
Accepted source commit: 35df73455f0c2bbcc524a901af2ac6dcf60cee39
Technical acceptance: PASS — 5/5 fresh isolated runs
Production: untouched. No merge or deployment performed.

## Five independent runs

Each run used a separate ephemeral tenant and API key, real Ollama calls, authenticated tenant-scoped evidence retrieval, and independent IGOR chain verification.

| Run | Run ID | NINA | IGOR | Replay | LLM calls / IDs | Result | Evidence | Chain |
|---|---|---|---|---|---:|---:|---:|---|
| 1 | 5574e692-94f5-421e-94b2-ce8b8547f265 | VERIFIED | VERIFIED | VERIFIED | 6/6 | 391 | 9 | VERIFIED |
| 2 | 03af81bc-3e02-4bf2-a73a-96a727aed536 | VERIFIED | VERIFIED | VERIFIED | 6/6 | 391 | 9 | VERIFIED |
| 3 | d8238e3f-5324-4de1-9674-ad978a98a337 | VERIFIED | VERIFIED | VERIFIED | 6/6 | 391 | 9 | VERIFIED |
| 4 | 5c44f4c9-88ef-4731-82e2-5613bc07f7ca | VERIFIED | VERIFIED | VERIFIED | 6/6 | 391 | 9 | VERIFIED |
| 5 | a7b23e8c-2fa2-4076-bdd9-7c8e97af98f8 | VERIFIED | VERIFIED | VERIFIED | 6/6 | 391 | 9 | VERIFIED |

All five used provider ollama, model qwen2.5:0.5b-instruct, and source commit 35df73455f0c2bbcc524a901af2ac6dcf60cee39. Human Gate stayed REVIEW; execution permission stayed REVIEW; external actions stayed NOT_AUTHORIZED.

Machine-readable acceptance summary on KRZYSIEK:
D:\OLA\Work\Evidence-Control-Room-v1\artifacts\acceptance-summary-134735a3305f47d89a2efa9ff148fb26.json

Summary: PASS; required 5; attempted 5; passed 5; all run IDs unique; exit code 0.

## Network and cleanup

Network proof:
D:\OLA\Work\Evidence-Control-Room-v1\artifacts\network-proof-0b9dac7c8d184a0c8f80d083622e420c.json

The publisher route guard exited 0 and removed the default route. The app/Ollama network was Docker internal. TCP egress to 1.1.1.1:443 was blocked from the publisher and app namespaces. Only the publisher namespace exposed 127.0.0.1:18081.

After acceptance, no ola-ecr-test containers, volumes, or networks remained. Production containers ola-app, ola-ollama and ola-publisher remained healthy. Production files, configuration, database and secrets were not changed.

## Real evidence bundle and tamper test

Bundle:
D:\OLA\Work\Evidence-Control-Room-v1\artifacts\ola-evidence-5574e692-94f5-421e-94b2-ce8b8547f265.json

Verification:
D:\OLA\Work\Evidence-Control-Room-v1\artifacts\ola-evidence-5574e692-94f5-421e-94b2-ce8b8547f265.verification.json

The bundle contains the run and tenant IDs, source commit, task, provider/model, six response IDs, verification states, decision report, and all nine exact payload_json strings, sequence numbers and chain hashes.

Export result: unchanged bundle VERIFIED; mutated payload REJECTED; evidence count 9.
Manifest SHA-256: 9f518ce6cb92270639bbbe76d2657642e973f3712d9869bd7e4d026bff808f5e
Downloaded JSON file SHA-256: 2cc3a73e68f12a93de18193c29063271724604cf95e5736e20e38912c8530c94

The manifest is explicitly UNSIGNED_CHECKSUM_ONLY. Unkeyed SHA-256 is a change-detection checksum, not a digital signature or external HMAC verification.

## UI source proof and automated checks

Every acceptance receipt includes exact byte-comparison hashes for /, /evidence-control-room.mjs and /evidence-control-room.css. The runtime probe checked HTTP status, content types, no-store, nosniff, no-referrer, same-origin resource policy, root CSP, absence of inline scripts, browser storage/cookie/innerHTML use and external URL references.

Executed checks:
- Node bundle tests: 6/6 PASS.
- Python runtime contract tests: 8/8 PASS.
- FastAPI asset, evidence and Human Gate tests: 12/12 PASS.
- PowerShell script parser: PASS.
- Python syntax/AST checks: PASS.
- Focused LLM timeout, safe_expression, NINA, IGOR and tamper regressions: PASS.

## Remaining limits

- Manual interactive browser acceptance remains open. Browser-extension context was unavailable. Exact asset parity and automated UI/security checks passed, but keyboard-only use, screen-reader announcements, actual click/download and mobile interaction were not manually signed off.
- The evidence bundle checksum is not a digital signature; independent offline HMAC verification is not included.
- Replay limitations remain: independent agent-process isolation, semantic correctness of registered capabilities, and model-generated action results are not established. Agent execution boundary remains in_process.
- Human Gate remains REVIEW/BLOCK. No external action is authorized.
- Technical acceptance does not prove market demand, revenue, or production readiness.

## Release decision

Technical backend/runtime acceptance: PASS (5/5).
Evidence API and evidence bundle: PASS.
Production release, merge and deployment: NOT AUTHORIZED.

Keep the branch unmerged pending code review and manual browser/accessibility verification. No production cutover was performed.
