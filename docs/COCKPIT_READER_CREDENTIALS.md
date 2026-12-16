# OLA cockpit_reader credentials

## Purpose and privilege boundary

The `cockpit_reader` role is a dedicated, tenant-scoped, read-only API identity. It is not a general tenant key and it is not an approval identity.

The only application routes that opt into this role are:

- `GET /evidence`
- `GET /evidence/tip`
- `GET /evidence/{record_id}`

The application recognizes only the explicit role registry `tenant`, `execution_approver`, `report_reviewer`, and `cockpit_reader`; any unknown or malformed role is rejected with HTTP 403 (fail-closed). Every other route uses the default authentication path and returns HTTP 403 for the `cockpit_reader` role. In particular it cannot call `POST /nina-run`, `POST /evidence`, `POST /audit`, `POST /agent-run`, `POST /chat`, or checkout/approval operations. New endpoints must default-deny this role; an endpoint may opt in only after confirming that it is read-only and tenant-filtered.

The Live Cockpit telemetry endpoint is introduced by PR #370, which is currently based on a separate branch. Before that PR can use this credential, its `GET /cockpit/telemetry` handler must explicitly call `tenant_from_key(x_api_key, allow_cockpit_reader=True)`; do not infer access from the UI alone. The cockpit UI must not expose NINA execution controls when connected with this read-only credential.

## Credential lifecycle

- The raw key is generated with 32 bytes of cryptographic randomness and is stored only as the keyed scrypt fingerprint.
- `expires_at` and `revoked_at` are nullable BIGINT Unix timestamps in UTC seconds.
- Authentication checks revocation and expiry on every request. Revoked or expired keys receive HTTP 401. A cockpit_reader used outside its explicit read allowlist receives HTTP 403.
- Legacy keys are migrated with both lifecycle columns NULL and are not automatically expired or revoked. This schema change does not rotate existing credentials.
- Issuance is limited to 1 hour–30 days. Revocation is terminal: the CLI does not un-revoke keys or reuse their IDs.
- The API exposes no key-provisioning or self-promotion endpoint. Only the dedicated, restricted key-administration identity may issue or revoke this role.

## Migration ordering

PostgreSQL 16 or newer is required for per-membership `INHERIT`/`SET` controls. The migration rejects older versions before DDL. PostgreSQL runtime startup verifies the `ola_api_key_lifecycle_v1` and `ola_cockpit_reader_key_admin_v1` migration markers, the nullable BIGINT column contract, and the two safe key-admin functions. It does not run DDL. Therefore:

1. Back up the database and verify the dedicated migration role owns the OLA schema.
2. As a database administrator, pre-provision two distinct roles before migration:
   ```sql
   CREATE ROLE ola_cockpit_key_admin_owner
     NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   GRANT ola_cockpit_key_admin_owner TO ola_schema_owner
     WITH INHERIT FALSE, SET TRUE;

   CREATE ROLE ola_key_admin
     LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   ```
   Replace `ola_schema_owner` with the actual schema-owner/migration login used by `OLA_DATABASE_MIGRATION_URL`. Set the `ola_key_admin` password through the approved secret manager, not SQL history. Do not grant that login membership in any other role, or direct table/sequence/function privileges. The function-owner role must have no role memberships of its own. Its only allowed member is the OLA schema-owner/migration role; the verifier rejects any other direct or transitive member, including `INHERIT TRUE, SET FALSE` memberships.
3. Run `scripts/migrate_postgres.py` using `OLA_DATABASE_MIGRATION_URL` (never the runtime or key-admin URL). The migrator revokes schema CREATE from PUBLIC, removes PUBLIC EXECUTE from the three known trigger functions and the two lifecycle functions, removes pre-existing direct grants from `ola_key_admin` on those functions, and grants that login only schema USAGE plus EXECUTE on the two lifecycle procedures. Runtime verification rejects any additional PUBLIC, direct, or inherited EXECUTE ACL on any function or procedure in the application schema. It grants the function-owner role only SELECT (id, role, revoked_at), INSERT on the six required api_keys columns, and UPDATE (revoked_at), and grants schema CREATE temporarily for procedure deployment. CREATE is revoked from the function owner before commit. The verifier requires the schema owner to be the only role with CREATE; any extra role grant fails closed. The isolated owner is rejected if it has sequence privileges or EXECUTE on any unrelated application routine. On PostgreSQL 17+, it is also rejected if it has MAINTAIN on any table in the application schema. The two lifecycle functions are created/transferred under the isolated NOLOGIN owner.
4. Confirm both migration markers (`ola_api_key_lifecycle_v1`, `ola_cockpit_reader_key_admin_v1`), nullable BIGINT lifecycle columns, and function definitions/ACL checks. The runtime verifier also confirms the function-owner role has no login/superuser/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS attributes, no role memberships, no schema CREATE, no unrelated table privileges, and no SELECT on `api_keys.key_hash`.
5. Configure the API runtime database role with SELECT-only access to `api_keys`: retain SELECT, revoke INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES and TRIGGER (and `MAINTAIN` on PostgreSQL 17+), and remove membership in any role that has those grants. The schema verifier fails closed if the runtime identity can mutate this table or is a member of any role with DML grants on it, including non-inheriting memberships that still allow `SET ROLE`.
6. Deliver the `ola_key_admin` connection secret through the approved secret manager and set `OLA_DATABASE_KEY_ADMIN_URL` for the CLI. The migration has already applied the exact schema USAGE and two function EXECUTE grants; no manual GRANT is required. Do not give the role direct table/sequence access or role memberships.
7. Only then deploy a build containing this schema verifier. Do not run the migration against production as part of this PR review.

SQLite development databases add the columns idempotently at local startup.

## Key-administration database identity

Key issuance/revocation must not use `OLA_DATABASE_MIGRATION_URL`. The CLI accepts only `OLA_DATABASE_KEY_ADMIN_URL`, which must authenticate directly as the separate, restricted PostgreSQL role `ola_key_admin`: both `current_user` and `session_user` must equal `ola_key_admin`. This prevents a migration or other privileged login from passing the check merely by issuing `SET ROLE ola_key_admin`. This role is not the schema owner and must not be a member of the migration, runtime, or other privileged roles.

The dedicated `ola_key_admin` login receives no direct table or sequence privileges and no role memberships. The migration revokes PUBLIC EXECUTE from the three known trigger functions and from the two lifecycle functions, clears existing `ola_key_admin` grants on those functions, and then grants it EXECUTE on only the two lifecycle procedures. Runtime verification rejects any other PUBLIC, direct, or inherited routine EXECUTE ACL. PostgreSQL owns the privilege boundary through two fixed-purpose `SECURITY DEFINER` functions created and owned by the isolated `ola_cockpit_key_admin_owner` NOLOGIN role. The migration role can `SET ROLE` to this owner only for function deployment; the owner itself is not a member of any other role:

- `ola_issue_cockpit_reader_key(key_id, tenant_id, key_hash, ttl_seconds)` relies on the `api_keys.tenant_id` foreign key to reject unknown tenants, checks the 1-hour to 30-day TTL bound in PostgreSQL, validates the 64-character fingerprint, and inserts the role literal `cockpit_reader`. The caller cannot select a role.
- `ola_revoke_cockpit_reader_key(key_id)` locks the row, confirms the role is exactly `cockpit_reader`, and performs an idempotent revocation.

Both functions use `SET search_path = pg_catalog, pg_temp` (temporary schema last), fully qualified application table references, and have PUBLIC execution revoked. The migration and runtime verifier share one canonical source definition; runtime compares each stored `pg_proc.prosrc` byte-for-byte with that definition, verifies the `plpgsql` language and exact argument/result signature, and checks SECURITY DEFINER, pinned search_path, ownership, and ACLs. This rejects altered function bodies or callable contracts even when a replacement retains the expected SQL fragments. A PostgreSQL regression test creates temporary `api_keys` and `tenants` tables before calling the procedure to prove the permanent tables cannot be shadowed.

Grant only schema USAGE and EXECUTE on these exact signatures:

```sql
-- Pre-provision only; run once as a database administrator before migration.
CREATE ROLE ola_key_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS;

-- After scripts/migrate_postgres.py succeeds, the migration grants:
--   USAGE ON SCHEMA <application_schema>
--   EXECUTE on exactly ola_issue_cockpit_reader_key(...) and
--   ola_revoke_cockpit_reader_key(...).
-- Do not run any additional GRANT statements for this role.
```

Do not grant SELECT/INSERT/UPDATE or any other table privilege to `ola_key_admin`, and do not grant CREATE on the schema, DDL, or access to `tenants`, `api_keys`, `evidence_records`, `ola_evidence_chain_modes`, orders, payment records, or other application tables. Revoke inherited memberships that would provide additional access. Apply equivalent grants using the actual application schema name if it is not `public`. The key-admin role must not own the two functions or their schema and must not be a member of the migration, runtime, or other privileged roles.

Use an operator-controlled shell with `OLA_API_KEY_PEPPER` injected by the secret manager (at least 32 bytes) and `OLA_DATABASE_KEY_ADMIN_URL` injected separately from the migration URL. Do not put secret values in command history.

Issue a key with a bounded lifetime:

```bash
python scripts/manage_cockpit_reader_key.py issue --tenant-id <TENANT_ID> --expires-in-seconds 2592000
```

The script connects with the restricted key-admin URL and prints the raw API key once after the database transaction commits. Deliver it directly through an approved secret-delivery channel. Never paste it into GitHub, chat, logs, screenshots, analytics, or a ticket. The DB stores only the fingerprint.

Revoke by the non-secret key ID:

```bash
python scripts/manage_cockpit_reader_key.py revoke --key-id <KEY_ID>
```

The script refuses to revoke other key roles and records the first revocation timestamp. Access is denied on the next authentication attempt; in-flight requests that already passed authentication are not retroactively cancelled.

## Validation

Required tests cover:
- read access to tenant Evidence and tip;
- denial for write and execution endpoints;
- denial of expired and revoked keys;
- immediate authentication denial after revocation;
- idempotent revocation, rejection of non-reader/missing IDs, and no secret storage;
- dedicated key-admin URL, separate from the migration URL;
- 1-hour to 30-day TTL bounds;
- backward-compatible behavior for active `tenant` keys;
- additive SQLite migration;
- PostgreSQL nullable BIGINT schema and both migration markers;
- PostgreSQL key-admin issuance/revocation only through fixed-purpose `SECURITY DEFINER` functions, while denying direct table/sequence access, unrelated function/procedure EXECUTE (including PUBLIC ACLs), elevated-role INSERT/UPDATE, Evidence reads, and DDL;
- Runtime startup rejection when either key-admin function is PUBLIC-executable, executable/owned by the runtime role, or reachable through a direct/transitive non-inheriting `SET ROLE` membership.
- Runtime startup rejection when any role other than the schema owner has `CREATE` on the application schema.
- Runtime startup rejection if the function owner is not the isolated NOLOGIN role, has excessive table/schema privileges, or has any direct/transitive member other than the schema-owner migration role — including `INHERIT TRUE, SET FALSE` grants.
- Runtime startup rejection if the function owner has SELECT on `api_keys.key_hash`, unrelated table/sequence privileges, unrelated routine EXECUTE, or PostgreSQL 17+ MAINTAIN.
- PostgreSQL key-admin procedure refusal to revoke a non-`cockpit_reader` key, including verification that its lifecycle row remains unchanged.

A successful CI run is not proof that a real tenant key has been provisioned or used. Do not claim tenant telemetry is live until a tenant-owned read-only key is delivered securely and the authenticated route is exercised with a non-sensitive test tenant.
