# OLA Evidence Control Room v1 Implementation Plan

> **For agentic workers:** Use the host's available task-by-task implementation workflow. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an isolated OLA operator control room that presents real NINA runs, exports the exact authenticated evidence records, and passes repeatable integrity, security, and runtime acceptance tests without changing production.

**Architecture:** Keep the existing FastAPI execution engine and tenant-scoped evidence endpoints. Add a narrowly scoped raw-evidence field, a same-origin JavaScript module route, and a frontend that assembles a SHA-256 manifested export. Run the new branch in a distinct Docker Compose project with its own SQLite volume and a separate Ollama container using a copied local model artifact.

**Tech Stack:** Python 3.13 application image (existing Dockerfile), FastAPI, SQLAlchemy/SQLite, Ollama 0.40.24 with qwen2.5:0.5b-instruct, vanilla JavaScript ES modules, Node.js built-in node:test, pytest/TestClient, PowerShell, Docker Compose, GitHub Git Data API.

## Global Constraints

- Work only on branch feat/ola-evidence-control-room-v1-20261224, based on verified source commit b3221a3e2da00daeb6d22a4c88f9202d9e7585bb.
- Do not modify the active production panel directory, production Compose configuration, running production containers, production database/volumes, production secrets, or main.
- Use a separate Compose project, private network, test SQLite volume, copied test model store, and test-only ephemeral credentials.
- Do not copy, extract, or reuse the production DPAPI secret. Never store test keys in source, logs, screenshots, browser storage, URLs, test results, or evidence exports.
- No external actions, payment, mail, arbitrary shell, arbitrary filesystem, or network capability is authorized by this stage.
- Do not present historical or cached evidence as a fresh run.
- Preserve the distinctions between READY, SYSTEM_ACCEPTANCE, evidence integrity, semantic correctness, Human Gate, and execution authorization.
- A hash chain proves integrity properties of recorded data, not truth of a task or semantic correctness.
- The current agent execution boundary is in-process; this stage does not upgrade it to independent process isolation.
- Missing, partial, inconsistent, cross-tenant, or unverifiable data must fail closed or be explicitly marked incomplete. It must never be shown as VERIFIED.
- New live acceptance runs require five distinct Run IDs and actual provider/model response IDs.
- The stage is PASS only if every mandatory acceptance gate in the approved design passes. Any unmet gate produces NO-GO with preserved diagnostic evidence.
- Technical PASS does not establish market demand, revenue, or product-market fit.
- Do not merge or deploy to production without a separate explicit decision.

---

## Execution context and repository facts

Observed:
- Repository: krzysztofcieciwa07-ship-it/OLA.
- Current GitHub main and signed source commit: b3221a3e2da00daeb6d22a4c88f9202d9e7585bb.
- New branch created from that exact SHA: feat/ola-evidence-control-room-v1-20261224.
- Isolated local working copy: D:/OLA/Work/Evidence-Control-Room-v1/repo (262 copied files; web/index.html SHA-256 matches the signed source snapshot).
- Existing API contracts: POST /nina-run, GET /evidence/{record_id}, GET /health, and GET /readyz.
- GET /evidence/{record_id} currently returns parsed payload, hashes, run metadata, and tenant ID, but not exact raw payload_json.
- app.igor_evidence_verifier.verify_chain(records, environ=None) independently verifies the full tenant chain and V1–V5 envelopes; it does not import the writer's hashchain implementation.
- web/index.html currently embeds its script. Its evidence button retrieves rows and prints JSON; it does not download a file.
- Host has Node.js v24.24.0 and Docker Compose v5.8.1. Git and Python are not on the Windows PATH. Use GitHub Git Data API for branch commits, Node's built-in test runner, and an ephemeral Python test-runner container for pytest.

## Task 1: Isolated real-LLM test runtime and acceptance harness

**Files:**
- Create: Dockerfile.ecr (small overlay on the pinned, locally verified base image)
- Create: deploy/evidence-control-room/compose.yaml
- Create: deploy/evidence-control-room/nginx.conf
- Create: scripts/check_ecr_egress.py
- Create: scripts/prepare_evidence_control_room.ps1
- Create: scripts/evidence_control_room_smoke.py
- Create: tests/test_evidence_control_room_smoke_contract.py

**Interfaces:**
- Compose inputs: ECR_RUNTIME_COMMIT, ECR_MODEL_STORE, ECR_ARTIFACTS, ECR_WORKSPACE, test-only OLA_API_KEY_PEPPER, V4/V5 keyrings and active key IDs.
- App runtime: OLA_LLM_PROVIDER=ollama, OLA_LLM_MODE=required, OLA_LLM_MODEL=qwen2.5:0.5b-instruct, OLA_LLM_TIMEOUT=60 (bounded by runtime to 1–120 seconds), OLLAMA_BASE_URL=http://127.0.0.1:11434.
- Output: uniquely named artifacts/baseline-<attempt-id>.json and artifacts/preflight-<attempt-id>.json, and a machine-readable preflight result. No prior receipt may be overwritten. Artifacts must contain no API key or keyring material.

- [ ] **Step 1: Add focused failing tests**

Assert that the Compose file:
- uses a unique project/service/volume namespace;
- binds only 127.0.0.1:18081 for the application page;
- has a dedicated SQLite volume;
- puts test Ollama and OLA on a private internal network, with the OLA service sharing only the test Ollama network namespace for loopback model access;
- does not reference production container names, production DB paths, production compose files, or production secrets;
- requires a test-only API-key pepper and V4/V5 keyrings;
- does not authorize external capabilities.

Assert that the smoke harness:
- generates a new test tenant and API key in memory;
- never writes or prints the raw API key;
- runs one distinct, authorized real-LLM preflight request with requested_tools=["safe_expression","llm_agent"];
- sends the exact parser-supported task text: Calculate 17 * 23 and return the exact result;
- checks the actual result from the run's provenance.runtime evidence record;
- verifies evidence IDs using the authenticated detail endpoint;
- independently verifies the full tenant ledger with app.igor_evidence_verifier.verify_chain;
- preserves failed run receipts and does not silently replace a failed run.

- [ ] **Step 2: Verify expected failure**

Run: python -m unittest discover -s tests -p test_evidence_control_room_smoke_contract.py -v in the disposable Python test-runner container.

Expected: the tests fail because the Compose file and smoke harness do not exist yet.

- [ ] **Step 3: Implement isolated setup**

The PowerShell preparation script must:
1. Never overwrite an existing model manifest or blob; reuse an existing copy only after its SHA-256 matches.
2. Read only the Ollama manifests for qwen2.5:0.5b-instruct and their referenced blobs.
3. Copy the two matching manifest entries and referenced blob files into D:/OLA/Work/Evidence-Control-Room-v1/model-store.
4. Compare copied blob SHA-256 values with their manifest digest names.
5. Create a test-only Compose environment using cryptographically random ephemeral peppers and V4/V5 keys held only in the current process environment.
6. Never echo secret values.

The image build must:
- use Dockerfile.ecr to overlay the branch app/ and web/ trees on the existing local image ola-dios:b3221a3e2da00daeb6d22a4c88f9202d9e7585bb;
- verify the base image label equals that exact base commit before building;
- write ECR_RUNTIME_COMMIT to both org.opencontainers.image.revision and /app/ola-build-info.json;
- avoid rebuilding the pinned Python toolchain and avoid fetching a new base image;

The Compose file must:
- start a separate Ollama container with the copied test model store;
- share only the test Ollama network namespace with the test OLA app so OLA can call loopback Ollama without joining the production network;
- place Ollama and OLA only on ecr-private (Docker internal network, 172.30.42.0/24); keep their shared namespace without a default route;
- place publisher-netns on ecr-private (172.30.42.20) and ecr-ingress (172.31.42.10); host-publish only publisher-netns on 127.0.0.1:18081;
- run a one-shot publisher-route-guard sidecar in publisher-netns with NET_ADMIN only; it deletes the default route, verifies that no default route remains, and exits before Nginx starts;
- run unprivileged Nginx in that guarded namespace; it proxies to the OLA app at 172.30.42.10:8000;
- run scripts/check_ecr_egress.py from both app and publisher namespaces; require TCP connection to 1.1.1.1:443 to fail and persist a secret-free network-proof JSON before any NINA run;
- mount a new named SQLite volume at /data;
- mount a dedicated host artifact directory at /artifacts;
- mount the isolated repository read-only at /workspace so the smoke harness can run without copying test scripts into the production image;

- publish only the publisher namespace owner on 127.0.0.1:18081:8080; neither the app nor Ollama publishes a host port;
- disable restart policies and external-action integrations;
- set OLA_LLM_TIMEOUT=60 in the test runtime; the shared provider transport helper must honor configured values up to a hard ceiling of 120 seconds and reject non-finite values.
- persist one unique, secret-free diagnostic receipt per preflight attempt, including NINA/IGOR status, bounded reasons, LLM invocation and response-ID counts, replay, and Human Gate state.

The smoke script must create its test tenant/key using the test app's SessionLocal, then make real HTTP requests to http://127.0.0.1:8000/nina-run from inside the isolated app container. For the preflight run it must require:
- a unique run_id;
- NINA, IGOR, provenance, and replay verification statuses equal to VERIFIED;
- provider ollama, model qwen2.5:0.5b-instruct, invocation type real_llm, and six response IDs/invocations;
- each LLM HTTP request receives the configured 60-second timeout (runtime clamps requests to 1–120 seconds);
- an independently recovered exact result of 391;
- every ID in decision_report.evidence_ids retrieved successfully through GET /evidence/{id};
- every returned record's ID, tenant, run binding, sequence, hashes, and parsed payload preserved (the exact raw payload_json field is added and tested in Task 2);
- Human Gate remains REVIEW/BLOCK and no external action is authorized.

After the preflight run, independently read the complete test tenant ledger from the test SQLite DB and call app.igor_evidence_verifier.verify_chain(records, os.environ). Save only the verifier result, counts, source commit, tenant ID, and tip hash. Never export test keys.

- [ ] **Step 4: Verify focused pass**

Run: docker compose -p ola-ecr-test -f deploy/evidence-control-room/compose.yaml config --quiet.

Expected: exit code 0; Compose contains only isolated services, volume, and loopback listener.

Run: powershell -NoProfile -File scripts/prepare_evidence_control_room.ps1 -ValidateOnly.

Expected: model manifests and copied blob digests validate; production paths are read-only sources, and the destination is exclusively under the work directory; no secret is persisted.

- [ ] **Step 5: Run isolated runtime check**

Run: docker compose -p ola-ecr-test -f deploy/evidence-control-room/compose.yaml up -d --build.

Expected: test app and test Ollama start independently; http://127.0.0.1:18081/health returns 200; /readyz reports the test build's exact commit, CORE READY, and SYSTEM ACCEPTANCE NOT_VERIFIED; outbound network checks from the private bridge fail, and the test report records the result.

Run the smoke harness inside the test app container.

Expected: one fresh unique preflight run and one complete receipt; it records the true model/provider and independent verifier status. Any failed preflight yields BLOCKED.

- [ ] **Step 6: Commit the passing deliverable**

Create one atomic GitHub commit on feat/ola-evidence-control-room-v1-20261224 containing only Task 1 files, using the Git Data API (create blobs → create tree from branch tree → create commit → update ref with expected branch SHA). Verify the branch head and fetch each committed file afterward.

Commit message: test: add isolated evidence control room runtime.

## Task 2: Exact evidence payload contract and same-origin asset delivery

**Files:**
- Modify: app/main.py — home(), shared control-room asset headers, and authenticated get_evidence(record_id).
- Modify: tests/test_evidence_list.py
- Create: tests/test_evidence_control_room_assets.py

**Interfaces:**
- Existing: GET /evidence/{record_id}, authenticated by X-API-Key and tenant-scoped.
- New response field: payload_json — the exact stored serialized payload string, in addition to the existing parsed payload.
- New same-origin asset route: GET /evidence-control-room.mjs, returning web/evidence-control-room.mjs as JavaScript.
- Root page: GET / returns tracked web/index.html with no-store and restrictive same-origin CSP headers.

- [ ] **Step 1: Add focused failing tests**

Add tests that:
- create an authenticated test tenant and a record with a known payload;
- request GET /evidence/{id};
- assert existing fields remain unchanged and new payload_json is byte-for-byte the original stored string;
- assert an unauthenticated request is 401 and a different tenant cannot retrieve the record;
- assert GET / returns the exact bytes of tracked web/index.html;
- assert the root page includes default-src 'none', script-src 'self', connect-src 'self', frame-ancestors 'none', no-store, and no-referrer;
- assert GET /evidence-control-room.mjs returns the exact tracked module with JavaScript content type and no-store headers;
- assert missing assets fail closed with 503.

- [ ] **Step 2: Verify expected failures**

Run: python -m pytest -q tests/test_evidence_list.py tests/test_evidence_control_room_assets.py in the disposable Python test-runner container.

Expected: raw payload and module route assertions fail before the corresponding implementation.

- [ ] **Step 3: Implement the minimum backend changes**

In get_evidence(record_id), add payload_json: record.payload_json without removing or renaming any existing response field. Keep the authenticated tenant predicate unchanged.

Add a same-origin JavaScript asset route following the existing /human-gate.js pattern:
- resolve the file only from the tracked web directory;
- return 503 when the file is absent;
- return application/javascript;
- include Cache-Control: no-store, private; Pragma: no-cache; X-Content-Type-Options: nosniff; Referrer-Policy: no-referrer; and Cross-Origin-Resource-Policy: same-origin.

Add CSP and no-store/security headers to home(). Allow inline styles only if the page still contains its current style block; do not allow inline scripts. The executable module must be loaded from the same-origin route.

Do not change NINA execution, IGOR verification, replay semantics, Human Gate authorization, or database schema.

- [ ] **Step 4: Verify focused pass**

Run: python -m pytest -q tests/test_evidence_list.py tests/test_evidence_control_room_assets.py.

Expected: all six assertions pass, including the versioned TCP egress probe, internal app network, route-guarded publisher namespace, loopback-only host binding, fixed proxy route, source-pinned image, secret handling, and model provenance.

- [ ] **Step 5: Run affected integration checks**

Run: python -m pytest -q tests/test_nina_run_endpoint_contract.py tests/test_human_gate_ui.py tests/test_evidence_list.py tests/test_evidence_control_room_assets.py.

Expected: existing NINA/Human Gate contracts remain unchanged; new asset and payload tests pass.

- [ ] **Step 6: Commit the passing deliverable**

Commit only app/main.py, tests/test_evidence_list.py, and tests/test_evidence_control_room_assets.py through one atomic GitHub Git Data API commit.

Commit message: feat: expose exact evidence payload for audit export.

## Task 3: Evidence-first Control Room UI and downloadable bundle

**Files:**
- Modify: web/index.html
- Create: web/evidence-control-room.mjs
- Create: tests/ui/evidence-control-room.test.mjs

**Interfaces:**
- Browser API: GET /health, GET /readyz, POST /nina-run, GET /evidence/{record_id}, and GET /evidence-control-room.mjs.
- Module exports for tests: buildEvidenceBundle({runResponse, evidenceRecords, exportedAt}), serializeEvidenceBundle(bundle, cryptoProvider), and verifyEvidenceBundle(text, cryptoProvider).
- Download format: one JSON envelope containing bundle and a separate manifest object with SHA-256 over canonical UTF-8 bytes of the bundle payload. Do not place the digest inside the bytes it hashes.

- [ ] **Step 1: Add focused failing Node tests**

Use Node's built-in node:test and node:assert/strict; do not add npm dependencies.

Test:
- complete run response plus exact evidence set builds a schema-versioned bundle;
- missing IDs, duplicate IDs, extra records, wrong run ID, mixed tenants, missing payload_json, malformed hashes, or invalid sequence values are rejected;
- the bundle preserves exact raw payload_json, prev_hash, record_hash, source commit, provider/model, response IDs, IGOR checks, replay scope/limitations, Human Gate, and external-action status;
- canonical manifest SHA-256 verifies unchanged content;
- changing one byte or one payload field without updating the manifest fails verification;
- a missing/invalid manifest fails closed;
- no module code writes API credentials to localStorage, sessionStorage, URL, logs, or downloaded files.

- [ ] **Step 2: Verify expected failures**

Run: node --test tests/ui/evidence-control-room.test.mjs.

Expected: tests fail because the module and bundle builder do not yet exist.

- [ ] **Step 3: Implement bundle builder and UI flow**

The ES module must:
- read health/readiness separately and never turn CORE READY into system acceptance;
- hold the API key only in the password input and active call scope;
- submit POST /nina-run with exactly requested_tools: ["safe_expression","llm_agent"] for the configured live local demonstration;
- never retry automatically after timeout or a lost response;
- show run ID, task ID, source commit, provider/model, invocation count, response IDs, NINA, IGOR, replay, policy, Human Gate, and execution authorization from actual response fields;
- retrieve every evidence ID from decision_report.evidence_ids through the authenticated detail endpoint;
- require exact one-to-one ID coverage, one tenant, expected run binding, valid sequence values and 64-character hashes before marking the evidence set complete;
- preserve exact payload_json for independent audit tooling;
- derive the human-readable action result only from the corresponding provenance.runtime record's payload.result; if absent, show “result not returned” and do not infer a result from model prose;
- create the bundle envelope and digest using Web Crypto SHA-256;
- trigger a real .json download using Blob/object URL/anchor download and revoke the object URL afterward;
- block export on incomplete records or manifest verification failure;
- render all server- and model-originated values through textContent, never innerHTML;
- announce asynchronous status changes through a persistent aria-live="polite" region;
- clear the API key on pagehide;
- contain no third-party fetches or browser storage access.

The HTML must show separate sections for live runtime state, task/result, NINA/IGOR verification, evidence timeline, limitations, and Human Gate. Keep explicit REVIEW/BLOCK and NOT_AUTHORIZED visible; do not use a green success indicator for them.

- [ ] **Step 4: Verify focused Node pass**

Run: node --test tests/ui/evidence-control-room.test.mjs.

Expected: all bundle, digest, tamper, completeness, and fail-closed tests pass.

- [ ] **Step 5: Verify integration and accessibility contracts**

Run: python -m pytest -q tests/test_evidence_control_room_assets.py tests/test_evidence_list.py and node --check web/evidence-control-room.mjs.

Expected: page and module route return exact tracked content; raw records remain tenant-scoped; module syntax passes.

Run the page in the isolated browser at http://127.0.0.1:18081/ and verify keyboard-only operation, focus visibility, live status announcements, mobile-width layout, actual downloaded JSON, and key clearing on page exit. Record manual checks with browser version and test timestamp; do not claim these checks passed before performing them.

- [ ] **Step 6: Commit the passing deliverable**

Commit only web/index.html, web/evidence-control-room.mjs, and tests/ui/evidence-control-room.test.mjs through one atomic GitHub Git Data API commit.

Commit message: feat: add evidence first control room and verified export.

## Task 4: End-to-end acceptance, mutation proof, and release decision

**Files:**
- Modify: scripts/evidence_control_room_smoke.py — finish five-run HTTP acceptance and receipt output.
- Create: scripts/verify_evidence_control_room_bundle.py
- Create: tests/test_evidence_control_room_release.py
- Create: docs/reports/evidence-control-room-v1-acceptance.md
- Create at runtime only: artifacts/release-decision.json, artifacts/evidence-bundle-<run-id>.json, and run receipts. Never commit credentials or runtime-specific secret material.

**Interfaces:**
- Inputs: isolated Compose environment, test-only keyring, five real run receipts, downloaded evidence bundle.
- Outputs: independent chain verifier result, expected/mutated bundle verification outcomes, full test report, machine-readable PASS/NO-GO decision.

- [ ] **Step 1: Add failing acceptance tests**

Assert that:
- a bundle with exact report evidence IDs and raw payload strings verifies;
- a changed byte with an unchanged manifest is rejected;
- a missing evidence record is rejected;
- cross-tenant or wrong-run substitution is rejected;
- source artifact digest mismatch yields NO-GO;
- fewer than five fresh run IDs yields NO-GO;
- a deterministic fallback is not accepted as a real Ollama run;
- an IGOR/replay failure does not display overall VERIFIED;
- Human Gate REVIEW/BLOCK remains distinct from execution permission;
- any missing/partial run receipt, test output, cleanup proof, or report digest yields NO-GO.

- [ ] **Step 2: Verify expected failures**

Run: python -m pytest -q tests/test_evidence_control_room_release.py in the isolated test runner and node --test tests/ui/evidence-control-room.test.mjs.

Expected: missing acceptance aggregation and bundle mutation assertions fail before final implementation.

- [ ] **Step 3: Implement release verifier and decision writer**

The independent verifier script must:
- parse the downloaded bundle as JSON;
- recompute SHA-256 over canonical bundle bytes and compare to the manifest;
- compare bundle evidence IDs exactly with the run's decision report;
- compare each exported raw payload_json, ID, tenant, sequence, and hash to the matching record retrieved from the isolated tenant ledger;
- call the existing independent app.igor_evidence_verifier.verify_chain on the complete tenant ledger using only the ephemeral test keyring already in the isolated container environment;
- emit a bounded verifier receipt that records verifier version, run IDs, tenant ID, record count, first/last sequence, tip hash, and result, but never the keyring or pepper.

The release decision writer must set PASS only when all specification gates are satisfied:
- exact tracked-vs-served SHA-256 parity;
- 5/5 unique fresh real Ollama runs;
- 100% evidence-ID and payload completeness for each run;
- independent full-chain verification PASS;
- unchanged bundle verifies and mutated bundle fails;
- fail-closed, secret-handling, and security tests pass;
- manual browser and accessibility checks are recorded as passed;
- test Compose cleanup succeeds and production remains untouched.

Otherwise set NO-GO and enumerate the exact failed or missing gates. Never lower thresholds after a failed test.

- [ ] **Step 4: Verify focused acceptance tests**

Run: python -m pytest -q tests/test_evidence_control_room_release.py.

Expected: all positive/negative bundle checks and release-decision calculations pass.

- [ ] **Step 5: Run the complete stage acceptance**

Run the targeted Python suites in a disposable runner container. From PowerShell:

    $repo = 'D:/OLA/Work/Evidence-Control-Room-v1/repo'
    docker run --rm --network bridge -v "$repo:/workspace:ro" -w /workspace python:3.11-slim sh -lc "pip install --no-cache-dir -r requirements.txt && python -m pytest -q tests/test_evidence_list.py tests/test_nina_run_endpoint_contract.py tests/test_igor_independent_evidence.py tests/test_independent_verifier_tamper.py tests/test_human_gate_ui.py tests/test_evidence_control_room_assets.py tests/test_evidence_control_room_smoke_contract.py tests/test_evidence_control_room_release.py"

Run JavaScript tests and syntax check:

    Set-Location 'D:/OLA/Work/Evidence-Control-Room-v1/repo'
    node --test tests/ui/evidence-control-room.test.mjs
    node --check web/evidence-control-room.mjs

Run isolated five-run runtime tests with Compose, save all receipts, verify stable /health and /readyz during a 12-second observation window, and inspect production container IDs, statuses, and production panel hash before/after. Expected: no production change.

Run: docker compose -p ola-ecr-test -f deploy/evidence-control-room/compose.yaml down --volumes --remove-orphans.

Expected: exit code 0 and no ola-ecr-test containers, networks, or volumes remain. Preserve test reports outside the Compose volume.

- [ ] **Step 6: Commit verified acceptance artifacts and review**

Commit only non-secret tests, scripts, Compose files, and the human-readable acceptance report. Do not commit raw test API keys, V4/V5 keyrings, local model blobs, tenant-level runtime data, or any file containing secrets.

Create a draft pull request only if all mandatory gates are PASS. If any gate is NO-GO, leave the branch unmerged and attach the failure report. Do not merge, promote, or modify production.

Commit message: test: add evidence control room acceptance proof.

## Unresolved external decisions

- **Production deployment:** not authorized by this plan; requires a separate explicit approval after code review and PASS.
- **Production panel cutover:** the active Nginx publisher currently serves an external runtime panel, not the tracked web/index.html. This stage proves the branch's app-root artifact in isolated staging only. Changing the production publisher's mount/source is a separate release decision.
- **Market validation:** the 10-person demonstration experiment and commercial pilot are subsequent activities, not a condition for technical branch acceptance and not part of this implementation commit.
- **Offline third-party verification of V5 HMAC:** the V5 keyring must never be exported to browser or bundle. The downloadable bundle carries raw payloads and IGOR's verifier receipt; full cryptographic chain re-verification runs in the isolated server environment with its ephemeral keyring. A customer-facing external verifier/signature is a separate design, not silently included here.