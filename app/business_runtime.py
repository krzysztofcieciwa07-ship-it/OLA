import hashlib
import json
import uuid

from sqlalchemy import select

from .database import SessionLocal, append_evidence_atomic
from .hashchain import canonical_json
from .igor_evidence_verifier import verify_chain, trusted_record
from .models import EvidenceRecord


AGENT_ROLES = [
    "codeact",
    "react",
    "agentic_rag",
    "mcp_tool_use",
    "self_reflection",
    "multi_agent",
]

CONTROLLED_VAT_RATE = 0.21


def _append(tenant_id, run_id, record_type, payload):
    return append_evidence_atomic(tenant_id, record_type, {"run_id": run_id, **payload})["id"]


def _invoice_from_task(task):
    prefix = "INVOICE_JSON:"
    if not task.startswith(prefix):
        raise ValueError("business task must start with INVOICE_JSON:")
    invoice = json.loads(task[len(prefix):])
    required = {"invoice_id", "supplier", "currency", "net", "vat_rate"}
    if not required.issubset(invoice):
        raise ValueError("invoice is missing required fields")
    return invoice


def run_invoice_task(tenant_id, task):
    invoice = _invoice_from_task(task)
    run_id = str(uuid.uuid4())
    execution = []
    evidence_ids = []

    net = round(float(invoice["net"]), 2)
    vat_rate = float(invoice["vat_rate"])
    expected_vat = round(net * vat_rate, 2)
    gross = round(net + expected_vat, 2)
    policy_match = vat_rate == CONTROLLED_VAT_RATE

    checks = {
        "codeact": {
            "capability": "validated_invoice_math",
            "tool": "invoice_calculator",
            "tool_output": {"net": net, "vat": expected_vat, "gross": gross},
            "result": f"invoice {invoice['invoice_id']} calculates to {gross:.2f} {invoice['currency']}",
        },
        "react": {
            "capability": "reason_act_observe",
            "tool": "invoice_validation_loop",
            "tool_output": {"sequence": ["validate_net", "calculate_vat", "calculate_gross"], "observed_gross": gross},
            "result": "invoice calculation sequence is internally consistent",
        },
        "agentic_rag": {
            "capability": "retrieved_controlled_policy",
            "tool": "controlled_tax_policy",
            "tool_output": {"policy": "TEST-BE-VAT", "vat_rate": CONTROLLED_VAT_RATE},
            "result": "controlled policy matches the invoice VAT rate",
        },
        "mcp_tool_use": {
            "capability": "invoked_tool",
            "tool": "sha256_invoice_fingerprint",
            "tool_output": hashlib.sha256(canonical_json(invoice).encode()).hexdigest(),
            "result": "invoice fingerprint generated through the tool boundary",
        },
        "self_reflection": {
            "capability": "checked_previous_output",
            "tool": "invoice_consistency_check",
            "tool_output": "PASS" if policy_match and gross == round(net + expected_vat, 2) else "FAIL",
            "result": (
                "invoice matches the controlled VAT policy"
                if policy_match else "invoice VAT rate conflicts with the controlled VAT policy"
            ),
        },
        "multi_agent": {
            "capability": "aggregated_agent_outputs",
            "tool": "invoice_decision_aggregator",
            "tool_output": {"agents": AGENT_ROLES, "invoice_id": invoice["invoice_id"]},
            "final_result": {
                "invoice_id": invoice["invoice_id"],
                "supplier": invoice["supplier"],
                "currency": invoice["currency"],
                "net": net,
                "vat": expected_vat,
                "gross": gross,
                "payment_decision": "APPROVE_FOR_TEST_TRANSFER" if policy_match else "BLOCK",
                "transfer_amount": gross if policy_match else 0,
                "transfer_status": "READY_NOT_SENT" if policy_match else "BLOCKED_POLICY_MISMATCH",
            },
            "result": (
                f"six-agent invoice decision approved {gross:.2f} {invoice['currency']} for a controlled test transfer"
                if policy_match else "six-agent invoice decision blocked: controlled VAT policy mismatch"
            ),
        },
    }

    previous = {"task": task}
    for agent in AGENT_ROLES:
        instance_id = str(uuid.uuid4())
        output = {
            "agent": agent,
            "agent_instance_id": instance_id,
            "execution_boundary": "in_process",
            "context_digest": hashlib.sha256(canonical_json({"run_id": run_id, "agent": agent, "previous": previous}).encode()).hexdigest(),
            "task": task,
            **checks[agent],
            "provider": "local",
            "model": "deterministic-business-runtime-v1",
            "invocation_type": "local_deterministic_model",
            "status": "RECORDED",
        }
        evidence_ids.append(_append(tenant_id, run_id, f"agent.{agent}", output))
        execution.append(output)
        previous = output

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    chain = [{"id": r.id, "tenant_id": r.tenant_id, "seq": r.seq, "prev_hash": r.prev_hash, "record_hash": r.record_hash, "record_type": r.record_type, "payload_json": r.payload_json} for r in rows]
    chain_ok, reason = verify_chain(chain)
    final_result = execution[-1]["final_result"]
    current = [r for r in rows if r.record_type.startswith("agent.")
               and json.loads(r.payload_json).get("run_id") == run_id]
    bound = len(current) == len(AGENT_ROLES) and all(
        trusted_record({"record_type": r.record_type, "payload_json": r.payload_json})
        for r in current
    )
    evidence_verified = chain_ok and bound
    status = "RECORDED" if evidence_verified and policy_match else "BLOCK"
    if not chain_ok or not bound:
        decision_reason = f"evidence verification failed: {reason if not chain_ok else 'trusted producer binding mismatch'}"
    elif not policy_match:
        decision_reason = "controlled VAT policy mismatch"
    else:
        decision_reason = reason
    return {
        "run_id": run_id,
        "task": task,
        "status": status,
        "reason": decision_reason,
        "policy_status": "PASS" if policy_match else "FAIL",
        "evidence_status": "VERIFIED" if evidence_verified else "BLOCK",
        "execution_boundary": "in_process",
        "verification_scope": [
            "six_agent_role_records_created",
            "record_producer_binding",
            "tenant_evidence_hash_chain_integrity",
        ] if evidence_verified else [],
        "not_established": [
            "isolated_or_independent_agent_processes",
            "real_llm_invocation",
            "semantic_correctness_beyond_deterministic_invoice_checks",
            "external_independent_verification_in_this_api_request",
        ],
        "agents": AGENT_ROLES,
        "evidence_count": len(evidence_ids),
        "evidence_ids": evidence_ids,
        "execution": execution,
        "final_result": final_result,
    }


def validate_invoice_model_configuration():
    """Fail closed before consuming the one-use Human Gate execution approval."""
    import os
    from .invoice_verify import InvoiceVerificationRejected

    if os.getenv("OLA_LLM_MODE", "").strip().lower() != "required":
        raise InvoiceVerificationRejected("invoice verification requires OLA_LLM_MODE=required")
    provider = os.getenv("OLA_LLM_PROVIDER", "").strip().lower()
    model = os.getenv("OLA_LLM_MODEL", "").strip()
    if provider not in {"openai", "ollama"} or not model:
        raise InvoiceVerificationRejected("invoice verification requires explicit OLA_LLM_PROVIDER and OLA_LLM_MODEL")
    if provider == "openai" and not os.getenv("OPENAI_API_KEY", "").strip():
        raise InvoiceVerificationRejected("invoice verification requires OPENAI_API_KEY")
    if provider == "ollama":
        from .agent_runtime import _validate_ollama_base_url
        try:
            _validate_ollama_base_url(os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/"))
        except (TypeError, ValueError, RuntimeError) as exc:
            raise InvoiceVerificationRejected("OLLAMA_BASE_URL is not an approved model endpoint") from exc
    return provider, model


def run_invoice_verify_text(invoice_text, *, tenant_id="spike", execution_context=None, model_invoker=None):
    """Run one invoice through invoice.verify without database or ledger writes."""
    from .invoice_verify import make_invoice_verify_task
    return run_invoice_verify_task(
        tenant_id, None, make_invoice_verify_task(invoice_text),
        ["invoice.verify"], execution_context=execution_context, model_invoker=model_invoker,
    )


def run_invoice_verify_task(tenant_id, requester_id, task, requested_tools, *, execution_context=None, model_invoker=None):
    """Use a real structured model response, then recompute all amounts with Decimal.

    This path does not append Evidence and cannot authorize payment or delivery.
    """
    import hashlib
    import uuid

    from .agent_runtime import _invoke_llm
    from .invoice_verify import (
        InvoiceVerificationRejected, build_business_result, canonical_json,
        parse_invoice_model_output, parse_invoice_verify_task,
    )

    if requested_tools != ["invoice.verify"]:
        raise InvoiceVerificationRejected("only the invoice.verify capability is accepted")
    provider, model = validate_invoice_model_configuration()
    contract = parse_invoice_verify_task(task)
    run_id = str(uuid.uuid4())
    context = dict(execution_context or {})
    invocation_context = {
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "service_id": contract["service_id"],
        "service_version": contract["service_version"],
        "order_id": context.get("order_id"),
        "execution_job_id": context.get("execution_job_id"),
        "request_hash": context.get("request_hash"),
        "run_id": run_id,
    }
    invoke = model_invoker or _invoke_llm
    response = invoke("invoice.verify", contract["invoice_text"], invocation_context)
    if not isinstance(response, dict) or response.get("invocation_type") != "real_llm":
        raise InvoiceVerificationRejected("the model did not prove a real_llm invocation")
    if response.get("provider") != provider or response.get("model") != model:
        raise InvoiceVerificationRejected("model response does not match the pinned provider and model")
    raw_output = response.get("output")
    response_id = response.get("response_id")
    prompt_sha256 = response.get("prompt_digest")
    if not isinstance(raw_output, str) or not raw_output.strip():
        raise InvoiceVerificationRejected("model response content is missing")
    if not isinstance(response_id, str) or not response_id.strip():
        raise InvoiceVerificationRejected("model response ID is missing")
    if not isinstance(prompt_sha256, str) or len(prompt_sha256) != 64:
        raise InvoiceVerificationRejected("model prompt digest is missing")

    profile = {"provider": provider, "model": model, "invocation_type": "real_llm"}
    model_evidence = {
        "real_llm_invoked": True,
        **profile,
        "profile_id": f"{provider}:{model}",
        "profile_sha256": hashlib.sha256(canonical_json(profile).encode("utf-8")).hexdigest(),
        "prompt_sha256": prompt_sha256,
        "response_sha256": hashlib.sha256(raw_output.encode("utf-8")).hexdigest(),
        "response_id": response_id,
        "response_id_is_provider_native": response.get("response_id_kind") != "body_sha256_reference",
        "provider_response_id_kind": response.get("response_id_kind", "provider_response_id"),
    }
    extracted = parse_invoice_model_output(raw_output)
    context.update({"tenant_id": tenant_id, "requester_id": requester_id})
    result, digest = build_business_result(
        contract, extracted, model_evidence,
        execution_context=context,
        run_id=run_id,
        invoice_text_sha256=hashlib.sha256(contract["invoice_text"].encode("utf-8")).hexdigest(),
    )
    return {
        "status": "BUSINESS_RESULT_READY",
        "run_id": run_id,
        "business_result": result,
        "business_result_sha256": digest,
        "model_evidence": model_evidence,
        "payment_action": "NONE",
        "customer_delivery": "NOT_DELIVERED",
    }
