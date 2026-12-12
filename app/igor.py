from dataclasses import dataclass
import hashlib
import json

from .igor_evidence_verifier import verify_chain, trusted_record, is_privileged_type


@dataclass(frozen=True)
class IgorVerification:
    status: str
    reason: str
    checks: dict
    evidence_ids: tuple[str, ...] = ()


class IgorVerifier:
    """Independent verifier for NINA/OLA evidence.

    Igor does not trust a caller-provided status. It derives its terminal
    classification from the supplied records and expected provenance/outcome.
    """

    def verify_records(self, records, expected_commit, expected_task, expected_result, expected_provider=None, expected_model=None, expected_run_id=None):
        if not records:
            return IgorVerification("UNKNOWN", "missing evidence", {"chain": False})

        chain_ok, chain_reason = verify_chain(records)
        checks = {"chain": chain_ok}
        if not chain_ok:
            return IgorVerification("BLOCK", chain_reason, checks)

        # Only server-bound privileged records can authenticate an execution.
        # V1 hashes remain readable, but not trustworthy execution provenance.
        scoped_records = []
        for record in records:
            if not is_privileged_type(record.get("record_type")):
                continue
            payload = json.loads(record["payload_json"])
            if not isinstance(payload, dict):
                return IgorVerification("BLOCK", "malformed privileged event", checks)
            if expected_run_id is not None and payload.get("run_id") != expected_run_id:
                continue
            if not trusted_record(record):
                return IgorVerification("BLOCK", "legacy or untrusted execution evidence", checks)
            scoped_records.append(record)
        payloads = [json.loads(record["payload_json"]) for record in scoped_records]
        if not payloads:
            return IgorVerification("UNKNOWN", "missing current-run evidence", checks)
        # Only the actual runtime-source event families bind a run to code.
        # Arbitrary metadata fields on workflow, revenue, or payment records
        # must not turn those records into source-provenance claims.
        source_provenance_records = [
            (record, payload)
            for record, payload in zip(scoped_records, payloads)
            if (
                isinstance(record.get("record_type"), str)
                and record.get("record_type").startswith(("provenance.", "agent."))
            )
        ]
        checks["commit"] = (
            bool(expected_commit)
            and bool(source_provenance_records)
            and all(
                payload.get("commit") == expected_commit
                for _, payload in source_provenance_records
            )
        )
        if not checks["commit"]:
            return IgorVerification("BLOCK", "commit provenance mismatch", checks)

        # Task and result must be bound by the same current-run source record.
        # Unrelated workflow/revenue/payment records cannot satisfy either claim.
        source_payloads = [payload for _, payload in source_provenance_records]
        expected_task_digest = hashlib.sha256(expected_task.encode("utf-8")).hexdigest()

        def task_matches(payload):
            return (
                payload.get("task") == expected_task
                or payload.get("task_digest") == expected_task_digest
            )

        def result_matches(payload):
            return (
                str(payload.get("result")) == str(expected_result)
                or str(payload.get("tool_output")) == str(expected_result)
            )

        matching_task = any(task_matches(payload) for payload in source_payloads)
        checks["task"] = matching_task
        checks["task_binding"] = "sha256_commitment" if any(
            payload.get("task_digest") == expected_task_digest for payload in source_payloads
        ) else "plaintext_match" if matching_task else "missing"
        if not matching_task:
            return IgorVerification("BLOCK", "task mismatch", checks)

        matching_result = any(result_matches(payload) for payload in source_payloads)
        checks["result"] = matching_result
        if not matching_result:
            return IgorVerification("BLOCK", "result mismatch", checks)

        checks["task_result_binding"] = any(
            task_matches(payload) and result_matches(payload)
            for payload in source_payloads
        )
        if not checks["task_result_binding"]:
            return IgorVerification("BLOCK", "task/result binding mismatch", checks)

        # Provider/model checks use the aggregate runtime attestation and
        # agent events that actually carry invocation metadata. An agent event
        # without those fields still binds its source commit above.
        runtime_provenance_payloads = [
            payload
            for record, payload in zip(scoped_records, payloads)
            if (
                record.get("record_type") == "provenance.runtime"
                or (
                    isinstance(record.get("record_type"), str)
                    and record.get("record_type").startswith("agent.")
                    and any(
                        key in payload
                        for key in ("provider", "model", "invocation_type", "response_ids")
                    )
                )
            )
        ]
        if expected_provider is not None:
            checks["provider"] = bool(runtime_provenance_payloads) and all(
                payload.get("provider") == expected_provider
                and payload.get("invocation_type") == "real_llm"
                for payload in runtime_provenance_payloads
            )
            if not checks["provider"]:
                return IgorVerification("BLOCK", "provider provenance mismatch", checks)
            if expected_provider != "local":
                response_ids = []
                for payload in runtime_provenance_payloads:
                    candidate_ids = payload.get("response_ids", [])
                    if (
                        not isinstance(candidate_ids, list)
                        or any(
                            not isinstance(response_id, str) or not response_id.strip()
                            for response_id in candidate_ids
                        )
                        or len(candidate_ids) != len(set(candidate_ids))
                    ):
                        return IgorVerification(
                            "BLOCK", "malformed real LLM response ids", checks
                        )
                    response_ids.extend(candidate_ids)
                if not response_ids:
                    return IgorVerification("BLOCK", "real LLM response ids missing", checks)
                checks["response_ids"] = True
        if expected_model is not None:
            checks["model"] = bool(runtime_provenance_payloads) and all(
                payload.get("model") == expected_model
                for payload in runtime_provenance_payloads
            )
            if not checks["model"]:
                return IgorVerification("BLOCK", "model provenance mismatch", checks)

        checks["evidence"] = True
        evidence_ids = tuple(record.get("id") for record in scoped_records if record.get("id"))
        return IgorVerification("VERIFIED", "independent verification passed", checks, evidence_ids)
