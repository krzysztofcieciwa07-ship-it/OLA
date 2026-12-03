# CFR-2P-05 — OLA to Vantage read-only preflight boundary

**Candidate status:** Draft, feature disabled by default. This is an outbound preflight integration, not an execution adapter.

## Contract

- The integration is opt-in only: `OLA_VANTAGE_ENABLED=1`. The default is disabled.
- OLA authenticates its own caller first, then sends only the task text and a bounded task type to Vantage over an exact allowlisted HTTPS hostname. Loopback HTTP is supported for local tests only.
- Requests use a dedicated bearer credential, short connection/read/write timeouts, no ambient proxy environment, and no redirects.
- Vantage must return the v1 response schema, a request UUID, the exact expected Vantage source commit, the exact SHA-256 of the UTF-8 task text, and the conservative server-assigned `anonymous_tool` source class.
- OLA requires `effect_authorization=NONE`. Any missing/invalid response, mismatch, timeout or transport failure becomes `UNAVAILABLE/BLOCK`.
- `HUMAN_APPROVAL` is never auto-approved. It is returned as an OLA deny/hold reason until a real Human Gate explicitly authorizes a particular effect.
- OLA records only the task SHA-256, Vantage request ID, source commit, source class, scores, decision and route. Raw task text and the API token are not written to Vantage preflight evidence.
- OLA's existing `ExecutionSafetyGate`, tenant evidence chain, signed Human Gate and execution worker remain authoritative. Vantage `ALLOW` cannot grant an external effect or bypass any OLA gate.

## Integrated entry points

- `POST /agent-run`: Vantage preflight runs only after OLA's own execution decision is ALLOW and before `run_agent_task`.
- `POST /nina-workflow`: Vantage preflight runs before the NINA planner/LLM.
- `POST /nina-run`: Vantage preflight runs before the NINA execution worker.

When the feature flag is disabled, all three routes retain their existing behavior and make no Vantage network call.

## Deployment requirements not provided by this PR

- A Vantage service address on HTTPS behind a separately reviewed TLS/mTLS ingress.
- A strong random bearer token configured in Vantage as its SHA-256 digest and in OLA as a secret.
- Exact Vantage runtime commit in `OLA_VANTAGE_EXPECTED_COMMIT` and hostname in `OLA_VANTAGE_ALLOWED_HOSTS`.
- Independent source/image attestation for the Vantage service and operational monitoring.
- End-to-end staging test with the feature explicitly enabled and a human-reviewed rollback plan.

This PR does not deploy Vantage, configure secrets, enable the feature, authorize shell/tools, or grant production approval.
