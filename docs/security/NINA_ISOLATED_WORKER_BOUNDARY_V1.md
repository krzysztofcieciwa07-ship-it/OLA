# NINA isolated worker boundary v1 — design and acceptance contract

**Status:** implemented on isolated PR #390; exact-SHA CI and real Docker staging are still pending; not production-approved.  
**Parent baseline:** `d273c46cad5700cffde1a9de7fd2d5719406c9ca` (PR #389 head).  
**Purpose:** replace the current in-process agent execution path with a separately contained worker boundary without moving tenant evidence, authorization, payment, or release authority into the worker.

## 1. Verified baseline

At the parent baseline:
- `app/agent_runtime.py` executes the six roles sequentially in the API process.
- Agent evidence explicitly records `execution_boundary: in_process`.
- `scripts/verify_agent_runtime.py` requires `in_process` and reports that isolated agent processes are not established.
- The OLA container runs as the non-root `ola` user, with `/app` read-only and `/data` writable.
- The staging Compose stack has an OLA API and a paid-order worker sharing the evidence volume. It does not yet define an isolated agent worker service.

## 2. Security decision

Use a separate, unprivileged agent-worker container reachable only over a dedicated internal Compose network. Do not treat Python threads, asyncio tasks, or an ordinary child process in the API container as an isolation boundary.

The OLA API remains the trusted supervisor and sole authority for:
- tenant identity and API-key authentication;
- NINA capability policy and allowlist validation;
- Human Gate and every external/financial effect decision;
- all database access and append-only evidence writes;
- provider credentials and allowlisted outbound LLM requests;
- independent verification and final verdict.

The agent worker is a constrained computation service. It must not receive database paths/volumes, tenant API credentials, payment credentials, Evidence encryption keys, OpenAI/Ollama secrets, Docker socket access, or host mounts.

## 3. Topology and containment

The staging/runtime topology must have:
- `ola` connected to its normal application network and a dedicated `internal: true` worker network;
- `ola-agent-worker` connected only to the dedicated internal worker network;
- no published host port for the worker;
- worker filesystem read-only, `/tmp` as bounded tmpfs, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID, bounded CPU/memory/PIDs, and a health check;
- no shared volume between OLA API and agent worker;
- no privileged mode, host network, host PID namespace, Docker socket, `SYS_ADMIN`, or added capabilities.

The worker service must have no external network route. Its dedicated Docker internal network is shared with the OLA API and paid-order supervisor so they can call the worker; Docker's internal network is not a directional ACL, so a compromised worker can attempt connections to those supervisors. Their application endpoints must continue to require their own authentication. The OLA API may broker a configured, explicitly allowlisted LLM call; provider response and provenance remain in the supervisor. The worker receives only bounded task/context data and capability labels. No provider request or LLM credential is available to the worker.

The public `/nina-workflow` route and the underlying `run_nina_workflow` service are blocked unless `OLA_AGENT_EXECUTION_MODE=in_process` is explicitly selected, until a worker-backed DAG adapter is implemented. This means both `isolated_worker` and unknown execution-mode values fail closed. Legacy real-Ollama, IGOR and provenance compatibility producers are explicitly pinned to `in_process` and are not isolation proofs. The public `/nina-run`, `/agent-run` and approved paid-order execution paths use the shared isolated-worker runtime.

Each role invocation runs in a fresh, resource-limited child process inside the worker container. This is process separation for crash/resource containment, not a separate trust domain for each role: all role children share the worker container's filesystem and network namespace. The worker container is the isolation boundary from the OLA API and evidence/payment services. A compromised worker must still be treated as capable of returning forged computation results; the supervisor's validation/evidence binding does not prove semantic correctness.

## 4. Worker protocol

- Accept only a strict, versioned JSON envelope with a bounded body size, timestamp, request ID, known agent role, known operation, task/input digests, and an explicitly validated capability subset.
- Authenticate supervisor requests with a dedicated, high-entropy worker-channel key; this key grants access only to the pure worker protocol and is not an application, tenant, database, or payment credential.
- The worker generates a fresh process-instance UUID at startup. The supervisor obtains it through an authenticated health challenge and includes it in every role request; the signed response echoes it. A request captured from a previous worker process is rejected after restart, even though the in-memory replay cache has been reset.
- Reject unknown fields, duplicate JSON keys, malformed digests, unknown roles/operations, oversized values, stale requests, and invalid authentication.
- Expose only fixed operations implemented in repository code. Never accept Python source, shell commands, executable paths, module names, dynamic imports, URLs, or arbitrary tool names.
- Worker subprocesses are created with a fixed executable and argument vector, `shell=False`, a sanitized environment, closed inherited file descriptors, bounded input/output, CPU/memory/file-size limits and a strict timeout. The fixed role implementation cannot spawn nested subprocesses or execute commands.
- Docker staging checks both the declared tmpfs configuration and the actual container mount table: exactly one active `/tmp` tmpfs with the reviewed bounded options. It also rejects privileged mode, host PID/IPC/UTS/user namespaces, cgroup namespace sharing and device passthrough. A same-UID process in the worker container must fail to open `/proc/1/environ`; otherwise the staging gate fails.
- Both the dedicated worker-isolation workflow and the standard local staging rehearsal configure `userns-remap=dockremap` on their ephemeral GitHub-hosted `ubuntu-latest` Docker daemons. This keeps every workflow using the shared staging verifier on the same minimum namespace policy. It allocates a non-overlapping 65,536-ID range in both `/etc/subuid` and `/etc/subgid`, restarts Docker, and fails unless `docker info --format '{{json .SecurityOptions}}'` reports `name=userns`. The real worker process then reads `/proc/self/uid_map` and `/proc/self/gid_map`; staging verifies that host UID/GID 0 are not mapped into the worker namespace and that container UID/GID 10001 map to distinct non-identity host IDs. `user_namespace_isolation_verified` is true only after both daemon mode and both effective maps pass. `HostConfig.UsernsMode=""` remains `daemon_default` because the remap is daemon-wide; that field alone is not treated as proof. This configuration and evidence apply only to the disposable CI runner, not to any production host.
- The worker explicitly sets Compose `cgroup: private`. Staging rejects an empty/default `HostConfig.CgroupnsMode` and requires Docker inspection to report `private`, because Docker's unset cgroup namespace mode can default to `host` on cgroup v1 and `private` on cgroup v2.
- The worker container does not enable Docker's `init: true` shim: the fixed Uvicorn process is PID 1, so there is no intermediate same-UID PID 1 process that could retain the channel key in its environment.
- In the hardened Compose profile, `OLA_AGENT_WORKER_PROCESS=1` makes the worker set Linux `PR_SET_DUMPABLE=0` during module import, before Uvicorn starts accepting requests. It repeats the check during health and before each child spawn. Because parent and child share a container UID, this prevents a child from inspecting the protected server through `/proc/<ppid>/environ` or ptrace under the dropped-capability profile. If the kernel protection cannot be enabled, process startup or execution fails closed.
- The worker returns data only. It cannot append Evidence, read tenant data, approve an action, or trigger payments.
- A per-role subprocess is not an independent security boundary from another role subprocess; the worker container remains a shared trust domain.
- The supervisor reads worker replies through an HTTP streaming client that rejects non-identity Content-Encoding and enforces a 1 KiB health-response cap and a 16 KiB role-response cap on raw body bytes before JSON decoding. A declared oversized Content-Length is rejected before body consumption; raw stream reads use 4 KiB chunks. It also checks a 4-second health and 10-second role-response duration budget between chunks, while the HTTP read timeout bounds any individual stalled read.
- The signed role response binds both the digest of `previous_output` and the digest of the complete normalized `prior_execution` list, so the multi-agent aggregation result is tied to the same upstream context the supervisor sent.
- Both the in-process verifier and the separate verifier reconstruct that normalized prior-agent list from earlier ordered Evidence records and independently compare its canonical digest with the signed worker response. Replay uses the same run verifier.
- OLA validates response schema, request/agent/instance binding, both input-context digests, exact capability list, response size, and protocol version before recording evidence.
- The exact response body, timestamp, worker instance UUID, HMAC signature, and SHA-256 digest are stored inside the signed Evidence record. The internal verifier, separate verifier, and replay recompute the response HMAC using the shared worker-channel key available to both worker and supervisors. This verifies a valid shared-key MAC and body consistency, not unique cryptographic attribution to the worker. The channel key itself is never persisted in Evidence.
- The replay cache is bounded to 4096 entries and fails closed when full; active nonces are not evicted. It is process-local and single-instance only. Cross-replica operation would require an atomic shared replay store and is not supported by v1.

## 5. Failure behavior

The production execution path must fail closed when:
- worker URL/key is absent or malformed;
- worker health/connection fails or a request times out;
- authentication, replay/timestamp, protocol, schema, size, or digest checks fail;
- the worker response references a different request/role/operation;
- the worker returns an unknown or unauthorized capability.

There must be no automatic in-process fallback. No successful/verified lifecycle record may be produced after a worker failure or partial six-agent run; persist a bounded failure record through the OLA supervisor if possible.

## 6. Evidence contract

Replace the existing `in_process` assertion only after the actual runtime boundary exists. Each agent evidence record must bind:
- `execution_boundary = isolated_worker_container_v1`;
- worker protocol/version and fixed sandbox profile identifier;
- run ID, request ID, role, task digest, input digest, output digest, source commit, and exact capability allowlist;
- worker process-instance UUID, exact signed response body, timestamp, response HMAC signature, SHA-256 digest, and the exact allowlist echoed by the worker;
- the supervisor's successful containment/configuration checks, independently inspected in Docker staging.

Do not claim independent trust domains merely because requests crossed HTTP. Evidence must distinguish container separation from additional per-role child-process separation, and explicitly list any limits that remain.

## 7. Required verification before Task 2 can close

1. Unit/contract tests for strict request and response schemas, HMAC authentication, timestamp/replay behavior, worker instance restart binding, capability allowlists, complete result schema, and digest binding.
2. Negative tests proving worker cannot access the Evidence DB, API/payment secrets, Docker socket, or non-allowlisted network; tests must exercise the actual built container, not just mocks.
3. Container inspection proving non-root UID, read-only root, no capabilities, no-new-privileges, no data volume, no published worker port, internal-only network, and configured resource limits.
4. Integration tests for all six roles through the worker, exact source/task/capability provenance, and independent IGOR verification.
5. Fault injection for unavailable worker, timeout, worker crash, malformed/oversized response, bad MAC, replay, and evidence-write failure. Every case must fail closed and must not report VERIFIED.
6. Existing API, Ollama, E2E, staging, paid-order, provenance, CodeQL, Trivy, and final production gates must pass on the exact new SHA. All six roles must run through the worker in the actual container integration test.
7. A new exact-SHA manifest must state only what was actually tested. Attestations and human approval remain separate release requirements.

## 8. Scope exclusions

This task does not add arbitrary code execution, shell access, browser/network tools, user-uploaded plugins, container management from the API, direct worker database access, automated Human Gate approval, payment execution, production deployment, per-role independent container isolation, or a claim of VM/hardware isolation.

## 9. Rollback

Keep the implementation on this branch and behind a fail-closed feature/configuration boundary until the full suite passes. Roll back by reverting the worker integration commits and returning to the previously reviewed PR #389 baseline. Do not edit `main` or merge PR #389 as part of this task.
