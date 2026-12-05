# Gitleaks triage — PR #368 — 2026-12-05

**Source:** OLA `main` exact SHA `dc01c8fa96845b8e072f0ba7121162285d06842a`
**Scanner job:** failed Gitleaks job `145675236988`
**Scope:** 26 unique fingerprints from the full-history scan log
**Disposition:** reviewed false positives / test fixtures / public metadata; no usable credential was identified in the inspected source contexts.
**Matched values:** intentionally not copied into this document.

## Method and safety decision

Each finding was traced to its reported immutable commit and file/line. The corresponding source context was inspected without reproducing matched values. The findings resolve to one of: explicit replacement placeholders, public Git SHA or deployment/resource identifiers, deterministic test-only values, credential-shaped negative-test input injected into an isolated temporary copy, a precomputed test hash, or an Ed25519 private-key *type annotation* in a signer whose test key is generated ephemerally.

No scanner rule or file path is globally disabled. `.gitleaksignore` receives only exact historical fingerprints in the form emitted by Gitleaks (commit, path, rule, line). A new match in a later commit or at another location remains eligible for detection. If any value is later shown to have been reused in an external environment, remove the exception, rotate/revoke the credential and treat it as an incident.

The November triage register (`gitleaks-triage-2026-11-21.json`) remains an immutable historical checkpoint; this note supersedes its provisional `UNCLASSIFIED` disposition only for the exact findings enumerated below after their source contexts were inspected.

## Findings and disposition

| # | Exact finding fingerprint | Source classification |
|---:|---|---|
| 1 | `67410ee41b00b0d15da0451d818b227ebb7e380c:.env.test.example:generic-api-key:8` | Explicit replacement text in a test environment example; not a configured credential |
| 2 | `d3b4d487f6533f43a1b43be49ead9cf84cc5106a:docs/continuity/EXECUTION_HANDOFF_2026-11-21.md:generic-api-key:205` | Public Git commit SHA in a dated continuity checkpoint |
| 3 | `208b40f47f0add6c8cf5da244e54ef7b92feb6ba:docs/continuity/EXECUTION_HANDOFF_2026-11-21.md:generic-api-key:40` | Deployment/resource identifiers in a staging inventory; not authentication material |
| 4 | `30e6099daded8f713a831f88e10f22cdce30142f:tests/test_gitleaks_exact_scan.py:generic-api-key:15` | Git SHA fixture in a scanner regression test |
| 5 | `7191d9d82121a05edd1272f2e48da5c977802fd7:tests/test_agent_supervisor.py:generic-api-key:384` | Deterministic container-inspection test fixture; not a credential issued to a service |
| 6 | `7191d9d82121a05edd1272f2e48da5c977802fd7:tests/test_agent_supervisor.py:generic-api-key:388` | Negative test deliberately supplies a forbidden worker environment variable; synthetic test input |
| 7 | `69a4d272c731b98b2b3c31f85fa606c9c6660382:tests/test_evidence_concurrency.py:stripe-access-token:142` | Test-only HMAC/evidence key material used to exercise keyed-digest behavior |
| 8 | `ea796edfbc77e910176a78bfb690e89dcefae5ac:tests/netlify-nina-pilot.test.mjs:stripe-access-token:121` | Credential-shaped fake token appended to an isolated temporary copy so a guard can prove it rejects the input |
| 9 | `64f7a0ff55ae1e9365eb331df1d21b38b2d78e4b:tests/test_human_identity_sod.py:generic-api-key:99` | Synthetic HR person-key fixture in a test of identity-to-person binding |
| 10 | `2ebdd228ca4571ca7b8a6b1e0135317e904cff0a:app/customer_bundle/signers.py:generic-api-key:37` | Ed25519 private-key type annotation in a test-only signer; key is generated in memory, not embedded |
| 11 | `87775f5e236bdb32f814c04e8b99434abca06116:app/customer_bundle/signers.py:generic-api-key:37` | Same type-annotation false positive at an earlier immutable commit |
| 12 | `5966fe03e16ad6e95828e480d3bf70d6972066ba:tests/test_checkout_idempotency.py:generic-api-key:381` | Synthetic idempotency test value in a negative test; not an account credential |
| 13 | `a3c181cb979849843b162ebe694154361e180894:tests/test_staging_safety.py:generic-api-key:11` | Deterministic pepper fixture set only through pytest monkeypatch |
| 14 | `a3c181cb979849843b162ebe694154361e180894:tests/test_staging_safety.py:generic-api-key:34` | Same test-only pepper in a staging teardown failure test |
| 15 | `5af50ef287c139e16ab85d89645b21443f6ca1c2:tests/test_staging_safety.py:generic-api-key:11` | Historical occurrence of the deterministic pytest fixture |
| 16 | `5af50ef287c139e16ab85d89645b21443f6ca1c2:tests/test_staging_safety.py:generic-api-key:34` | Historical occurrence of the deterministic pytest fixture |
| 17 | `65432cc17da12d5482c6c642110df709cc4989e1:tests/test_staging_safety.py:generic-api-key:11` | Historical occurrence of the deterministic pytest fixture |
| 18 | `65432cc17da12d5482c6c642110df709cc4989e1:tests/test_staging_safety.py:generic-api-key:34` | Historical occurrence of the deterministic pytest fixture |
| 19 | `7b825b3ba7e89bd29f4a93db8ca731f1ffaef1bc:tests/test_staging_safety.py:generic-api-key:11` | Historical occurrence of the deterministic pytest fixture |
| 20 | `7b825b3ba7e89bd29f4a93db8ca731f1ffaef1bc:tests/test_staging_safety.py:generic-api-key:34` | Historical occurrence of the deterministic pytest fixture |
| 21 | `b12abf9ea83611a0d991c2d702e9ed02facf693c:tests/test_human_identity_sod.py:generic-api-key:91` | Synthetic HR person-key fixture in a separation-of-duties test |
| 22 | `210a5207d8979bf4f0697849d7351c34a10e0ccf:tests/test_staging_safety.py:generic-api-key:11` | Historical occurrence of the deterministic pytest fixture |
| 23 | `210a5207d8979bf4f0697849d7351c34a10e0ccf:tests/test_staging_safety.py:generic-api-key:34` | Historical occurrence of the deterministic pytest fixture |
| 24 | `95d001f8e382cdb1d1a5587c324a3ffef9f22d82:tests/test_staging_safety.py:generic-api-key:11` | Historical occurrence of the deterministic pytest fixture |
| 25 | `95d001f8e382cdb1d1a5587c324a3ffef9f22d82:tests/test_staging_safety.py:generic-api-key:34` | Historical occurrence of the deterministic pytest fixture |
| 26 | `60378da7d49c908a9fdb99ad544c559fdc5207e1:tests/test_api_key_v2.py:generic-api-key:43` | Fixed precomputed hash used as a fixture in a legacy API-key rejection test; raw key is not stored |

## Validation required

- Re-run the exact-head Gitleaks job after this narrowly scoped fingerprint update.
- Verify that the Gitleaks job still scans the complete Git history and that no global rule/path allowlist was introduced.
- Review any new fingerprint separately; never auto-append scanner results.
- Retain the immutable artifact/log for the scan run and confirm no new live credential matches.
