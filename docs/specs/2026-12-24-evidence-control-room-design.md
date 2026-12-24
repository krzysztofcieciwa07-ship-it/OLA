# OLA Evidence Control Room v1 — Design Specification

**Date:** 2026-12-24  
**Status:** Draft for user review  
**Target:** Isolated OLA DI-OS development branch and isolated test deployment  
**Production impact:** None during this stage

## 1. Decision summary

Build an evidence-first operator interface for the existing OLA DI-OS runtime. The interface must turn an actual NINA execution into a readable result, a verifiable evidence bundle, and an explicit decision state. It must not simulate live work, upgrade a status beyond what the backend proves, or enable external actions.

This is a bounded product-hardening stage, not a rewrite of the OLA engine and not a claim of production readiness.

## 2. Verified baseline (2026-12-24)

The following was read from the connected Windows runtime:

- Containers `ola-app`, `ola-ollama`, and `ola-publisher` were reported healthy.
- `GET /health` returned HTTP 200 with `{"status":"ok"}`.
- `GET /readyz` returned HTTP 200 with `core_status=READY`, `system_acceptance=NOT_VERIFIED`, source commit `b3221a3e2da00daeb6d22a4c88f9202d9e7585bb`, and scope `local_core_only`.
- The served root page returned HTTP 200.
- The active panel file and tracked repository panel are different artifacts:
  - Active runtime panel SHA-256: `C2FF90F90E62FF434E260C5DFE638AAB2138347512489E23ABE40CCFE324D631`
  - Repository `web/index.html` SHA-256: `61F07204BB9F2B83EAF2C1D88500715F6AD2F9CA7869EEA9DB5E49AE3F89C62C`
- A historical smoke artifact exists at `D:\OLA\Evidence\LocalRuntime\NINA-IGOR-SMOKE.json`. It records a completed run with result 391, six Ollama LLM invocations, NINA VERIFIED, IGOR VERIFIED, nine decision-report evidence IDs, and a report SHA-256.
- The historical replay verification explicitly does **not** establish independent/isolated agent processes, semantic correctness of registered capabilities, or model-generated action results.
- The historical run's human gate blocked promotion pending human approval. External actions were not authorized.

These are baseline observations, not proof that a new run has passed.

## 3. Problem statement

There is a gap between backend evidence capability and the operator/customer experience:

1. The served panel and repository panel are not the same artifact.
2. The repository panel's evidence action fetches and prints individual records; it does not create a downloadable evidence bundle despite its label.
3. Results are presented largely as raw JSON rather than a concise execution summary plus drill-down evidence.
4. `/readyz` reports core readiness, while system acceptance remains NOT_VERIFIED. These two statuses must not be conflated.

The result is a system whose mechanisms are difficult to inspect and demonstrate consistently.

## 4. Goals

- Establish one tracked, versioned source for the Control Room in the isolated development branch.
- Show a real run's task, result, execution source, NINA status, IGOR checks, provenance, replay, policy, evidence count, run ID, source commit, and report digest.
- Export the actual evidence records for a run as a downloadable JSON file.
- Verify export completeness and hash-chain integrity independently of the UI display.
- Make failures and limits explicit; fail closed on missing, inconsistent, or unverifiable data.
- Keep production and external actions unchanged.
- Create repeatable automated acceptance tests and a machine-readable release decision.

## 5. Non-goals

- No redesign or rewrite of NINA, IGOR, the planner, or the execution engine unless a specific failing acceptance test proves it necessary.
- No enablement of LIVE execution, payments, email, shell, arbitrary filesystem, or other external capabilities.
- No public unauthenticated demo endpoint in this stage.
- No fabricated, prerecorded, or cached evidence presented as a live run.
- No claim that a verified hash chain proves semantic correctness or independent process isolation.
- No production deployment or merge to `main` as part of this design stage.
- No claim of revenue, customer conversion, or product-market fit from technical acceptance.

## 6. Proposed architecture

### 6.1 Source and deployment isolation

- Create a dedicated branch from the verified source commit.
- Create a separate working directory and test deployment, bound to a separate localhost port.
- Use a separate test database volume seeded only from a reviewed, read-only snapshot; never mount the production database volume into the test deployment.
- Use a distinct Compose project and private test network. Do not attach test containers to production containers or production service networks.
- Use a test-only API credential with no production privileges. Do not copy, extract, or reuse the production DPAPI secret.
- The Control Room page served by the test deployment must come from the branch's tracked source file.
- The test deployment must not mount or read the production panel directory as its source.
- Record commit SHA, file SHA-256, runtime image identifiers, and configuration digest in the test report.
- Do not modify the active production compose file, container, reverse proxy, secrets, or data volume.

### 6.2 UI data flow

1. Read `/health` and `/readyz`; display separate health, readiness, and acceptance states.
2. Operator enters a task and supplies the existing API key through the authorized input path. The key is memory-only for the page lifetime and must not be written to localStorage, sessionStorage, URL, exported bundle, or logs.
3. Submit the task to `POST /nina-run` with the narrowly scoped requested capability set.
4. Read the actual response. Display the result and statuses only from returned backend fields.
5. Collect evidence IDs from the decision report and retrieve the associated records through the authenticated evidence endpoint.
6. Verify bundle completeness and available chain metadata before enabling download.
7. Generate a JSON file from the retrieved records and a manifest. The download must be an actual file download, not appended JSON text on the page.
8. Keep human approval and external authorization visibly separate from NINA/IGOR verification.

No retry may automatically repeat an ambiguous execution. On timeout or network loss, the UI must tell the operator that execution status is unknown and direct them to check the run/evidence state before retrying.

### 6.3 Evidence bundle

The bundle contains, where returned and available:

- schema version and export timestamp;
- run ID and task ID;
- task digest / task binding;
- source commit and runtime provenance;
- provider, model, invocation type, and response IDs;
- NINA result/status;
- IGOR verification status and individual checks;
- replay verification status, scope, and `not_established` limitations;
- policy and Human Gate result;
- evidence IDs and complete raw records retrieved for those IDs;
- previous hashes, record hashes, sequence numbers, and tenant/run binding fields;
- export completeness and verification outcome.

The bundle must distinguish source-provided claims from independently recalculated checks. It must not claim that a model response is an execution result when the backend labels it advisory-only.

The bundle's own digest must be computed over the exact exported bytes and written as a sidecar `.sha256` file or recorded in a separate manifest. The download action must deliver both files or one archive containing both.
Do not include a self-referential digest field in the bytes being hashed.

If evidence retrieval is partial, IDs are missing, records belong to another run/tenant, or integrity checks fail, export is blocked or explicitly marked incomplete and unverifiable. An incomplete bundle must never be labelled VERIFIED.

## 7. UI behavior and trust states

The main screen contains:

- runtime health, core readiness, system acceptance, source commit, provider/model;
- safe task execution form with explicit capability scope;
- human-readable result;
- NINA and IGOR statuses and detailed checks;
- replay scope, including limitations;
- Human Gate and external-action authorization;
- evidence count, run ID, report digest, and download action;
- chronological execution/evidence timeline;
- clear error panel for authentication, validation, timeout, backend failure, partial evidence, and verification failure.

Status labels must preserve backend distinctions. In particular:
- `READY` is not `SYSTEM_ACCEPTED`;
- `VERIFIED` for evidence integrity is not semantic correctness;
- `Human Gate REVIEW/BLOCK` is not approval;
- absence of a failure is not proof of authorization.

Use textual labels and accessible status announcements (including appropriate live regions); color must not be the sole carrier of meaning.

## 8. Security and safety constraints

- Production files, data, and containers remain untouched in this stage.
- No credentials in source code, fixtures, logs, screenshots, URLs, exports, or test reports.
- No browser persistence of API keys.
- No third-party network calls from the panel.
- Preserve the existing backend authorization boundary.
- No execution of external actions; all demo capabilities remain allowlisted and non-side-effecting.
- Any test that intentionally corrupts evidence must operate on a copied fixture, never on production evidence or the live database.
- Use bounded response sizes and bounded evidence record counts; expose truncation as an error, not success.
- Render untrusted values as text, not executable HTML.

## 9. Acceptance tests and measurable exit criteria

This stage is **PASS** only when every mandatory gate below passes. A failed gate produces **NO-GO** with the observed failure and evidence attached; thresholds must not be lowered after a failure merely to obtain a pass.

### A. Source-of-truth integrity
- The test deployment serves the exact tracked panel artifact from the tested branch.
- SHA-256 of tracked artifact and bytes served by the test deployment match exactly.
- The test report records commit SHA and artifact SHA-256.
- No production file or deployment configuration is changed.

### B. New execution evidence
- Execute five new, distinct, authorized safe runs against the isolated test runtime.
- Each run has a unique run ID.
- Each run records its actual provider/model and response IDs where applicable.
- NINA and IGOR outcomes are captured from the backend, not inferred from UI text.
- The expected safe capability result is independently checked.
- All five runs must meet the specified expected outcome for a PASS. Any failure is retained and reported; it is not silently retried or replaced.

### C. Evidence export
- For every passing test run, every referenced evidence ID is retrieved or the run is explicitly failed.
- Export file contains all required records and correct run/tenant binding.
- Export can be opened and parsed as valid JSON.
- The actual downloaded bytes match the generated bundle digest.
- The UI does not claim a download when only displaying records.

### D. Integrity negative test
- An unchanged copied bundle passes verification.
- A copied bundle with one deliberate byte/field mutation fails verification.
- The negative test does not alter production database rows or original evidence.
- The test report records both outcomes and fixture digests.

### E. Fail-closed behavior
Test and record: invalid key, unauthorized request, HTTP 5xx, malformed response, empty evidence IDs, partial evidence retrieval, wrong run/tenant binding, hash mismatch, NINA failure, IGOR failure, replay failure, and timeout/ambiguous completion.
- No failure case may display overall VERIFIED or enable a misleading successful export.
- No timeout may trigger an automatic duplicate execution.

### F. Secret handling
- Automated source scan and browser test find no API key in URL, browser storage, console output, logs, or exported artifacts.
- Key input is cleared on page teardown.
- No third-party requests are made by the test panel.

### G. Accessibility and usability
- Keyboard-only operation works for execution, evidence inspection, and download.
- Status changes are announced to assistive technology.
- Focus indicators and textual status labels are present.
- At common desktop and mobile widths, critical status and evidence information remains available without horizontal page overflow.

### H. Release decision
- Test report includes each test, command, exit code, result, environment, commit, and artifact digest.
- Machine-readable `release-decision.json` states PASS or NO-GO and enumerates failed/missing gates.
- PASS permits a separate human-reviewed deployment proposal only. It does not authorize merge or production rollout automatically.

## 10. Metrics

Engineering metrics:
- source artifact parity: 100% exact SHA-256 match;
- new safe runs: 5/5 required for PASS;
- evidence completeness: 100% for every passing run;
- integrity tests: 2/2 expected outcomes (unchanged passes, mutated fails);
- fail-closed test cases: 100% block or explicitly mark unverified;
- secret-leak checks: zero occurrences;
- production changes during this stage: zero.

Product-validation metrics are a separate experiment after technical acceptance:
- 10 target-user demonstrations;
- at least 8/10 correctly identify what was executed and what the evidence verifies;
- at least 3/10 request an evaluation on their own task;
- at least one qualified pilot or letter of intent.

These are proposed experiment thresholds, not existing results or guaranteed outcomes. Failure means the positioning/demo must be revised; it does not justify falsifying technical results.

## 11. Risks and explicit limitations

- The currently active local runtime and source panel differ; isolation is mandatory to avoid accidental production change.
- Existing historical evidence is not a substitute for five fresh runs.
- The current model may fail to follow instructions reliably; capability output must be independently checked.
- A hash chain proves integrity properties of recorded data, not truth of the underlying task or semantic correctness.
- Agent execution currently reports an in-process boundary; this stage does not upgrade it to independent process isolation.
- Local authentication approval may be needed for new live runs. If unavailable, execution acceptance remains blocked; historical runs cannot be counted as new ones.
- Technical PASS does not prove market demand or revenue.

## 12. Delivery sequence and governance

1. After the user reviews and approves this document, freeze the design and keep it uncommitted until separate explicit commit authorization.
2. Create the isolated branch from the verified source commit.
3. Write failing tests first for the known gaps: served-source parity and real evidence download/export.
4. Implement the smallest UI/export changes that satisfy tests; avoid backend changes unless a failing test demonstrates a necessary contract gap.
5. Run security, integrity, functional, accessibility, and five-run acceptance tests in isolation.
6. Produce the evidence bundle, test report, and machine-readable PASS/NO-GO decision.
7. Present the diff and evidence for human review.
8. Do not merge or deploy to production without a separate explicit decision.

## 13. Definition of completion

The stage is complete only when the isolated branch contains the reviewed implementation and tests, all mandatory acceptance gates have passed, the actual evidence artifacts and test report are available, and a human has reviewed the release decision. Otherwise the outcome is NO-GO with a reproducible failure report.