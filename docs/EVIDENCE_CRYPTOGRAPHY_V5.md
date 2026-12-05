# Evidence Cryptography V5

## Scope

V5 adds the immutable database record ID to the authenticated HMAC envelope. The V1-V4 readers and stored records remain historical formats; no historical row is rewritten.

The implementation is reader-first and opt-in. The active application writer remains V4 until the separate runtime cutover has passed review and production gates.

## Authenticated material

V5 uses the domain separator `OLA-EVIDENCE-CHAIN-V5` and HMAC-SHA256 over canonical JSON containing:

- domain and protocol version
- key identifier
- immutable record `id`
- tenant ID and sequence
- predecessor hash
- record type and producer
- exact canonical `payload_json`

The record ID is generated before signing. Replacing only the stored record ID therefore changes the authenticated material and fails verification.

## Key handling

V5 uses separate variables `OLA_EVIDENCE_V5_KEYRING_JSON` and `OLA_EVIDENCE_V5_ACTIVE_KEY_ID`. Keys must be at least 256 bits. Old keys remain available for verification during rotation; new writes use only the active key.

No production V5 secret is provisioned by this change.

## Chain rules

- Historical V1-V4 records keep their original byte-level verification contracts.
- V5 requires a lowercase canonical UUID record ID.
- A tenant chain may transition from V1/V2/V3/V4 to V5 once.
- A chain that has entered V5 may not return to V1-V4.
- The database-enforced monotonic mode is introduced by the prerequisite stacked PR #354. The independent verifier and V4 writer also fail closed on downgrade.

## Rollout boundary

The V5 writer is exposed as an opt-in primitive only. It is not connected to `append_evidence_atomic` or business execution paths. Production cutover remains blocked until:

1. PR #354 database guard is merged and PostgreSQL migration is applied with the migration role.
2. All runtime projections preserve `EvidenceRecord.id`.
3. V5 runtime keys are provisioned through secret management.
4. The writer call sites, transaction tests, concurrency tests and rollback/downgrade tests pass.
5. The source-bound V5 workflow, Final Production Gate, independent review and explicit release approval pass.

This document does not claim that production is running V5.


## Read-only PostgreSQL V5 migration preflight

Before an operator-authorized PostgreSQL migration, run the preflight with a dedicated read-only database credential supplied only through `OLA_DATABASE_PREFLIGHT_URL`. The CLI intentionally refuses `OLA_DATABASE_MIGRATION_URL`, `OLA_DATABASE_URL`, and `DATABASE_URL` fallback values so a privileged migration secret cannot be selected accidentally:

```bash
OLA_DATABASE_PREFLIGHT_URL='postgresql+psycopg://…' \
  python scripts/preflight_postgres_evidence_v5.py
```

The command sets the PostgreSQL transaction to `REPEATABLE READ, READ ONLY`, so all inspection queries use one consistent database snapshot. It does not create, update, backfill, repair, or reconstruct evidence or mode-cache rows. Exit code `0` means the preflight found no blockers; exit code `2` means the operator must stop and investigate.

The preflight fails closed when:
- `ola_evidence_chain_modes` is absent while any `evidence_records` exist, regardless of record version;
- a cache entry has no evidence record for its tenant (`orphan_mode_cache_entry`);
- `last_seq` or the V5 activation flag disagrees with the immutable evidence history;
- the cache schema does not have the expected non-null types and `tenant_id` primary key;
- the evidence table does not have its canonical non-null column types, `id` primary key, or unique `(tenant_id, seq)` key;
- existing evidence payloads cannot be inspected safely.

A missing cache table is acceptable only when the evidence history is empty. The migration path runs the same preflight before its first schema write and holds SHARE locks on both the evidence table and its mode cache through the transaction to prevent concurrent writers from changing the inspected state between preflight and migration.

**This preflight is not production migration approval.** Run migrations only on the explicitly authorized target, with an approved snapshot and rollback plan. A green CI run against ephemeral PostgreSQL is not proof that a live database has passed this preflight.
