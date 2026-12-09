import json
import uuid

from app.business_runtime import run_invoice_task
from app.database import SessionLocal
from app.models import Tenant

INVOICE = {
    "invoice_id": "INV-TEST-2026-001",
    "supplier": "TEST-SUPPLIER",
    "currency": "EUR",
    "net": 1000.0,
    "vat_rate": 0.21,
}
TASK = "INVOICE_JSON:" + json.dumps(INVOICE, sort_keys=True, separators=(",", ":"))


def test_legacy_six_agent_invoice_runtime_is_not_the_invoice_verify_acceptance_path():
    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="business-invoice-test"))
        db.commit()

    result = run_invoice_task(tenant_id, TASK)
    assert result["status"] == "RECORDED", result
    assert result["execution_boundary"] == "in_process"
    assert "tenant_evidence_hash_chain_integrity" in result["verification_scope"]
    assert "real_llm_invocation" in result["not_established"]
    assert len(result["execution"]) == 6
    assert result["final_result"]["gross"] == 1210.0
    assert result["final_result"]["transfer_amount"] == 1210.0
    assert result["final_result"]["transfer_status"] == "READY_NOT_SENT"





def test_legacy_vat_policy_mismatch_blocks_transfer_without_claiming_invoice_verify_igor():
    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="business-invoice-vat-mismatch"))
        db.commit()

    invoice = {**INVOICE, "invoice_id": "INV-TEST-VAT-MISMATCH", "vat_rate": 0.25}
    task = "INVOICE_JSON:" + json.dumps(invoice, sort_keys=True, separators=(",", ":"))
    result = run_invoice_task(tenant_id, task)

    assert result["status"] == "BLOCK", result
    assert result["execution"][-2]["tool_output"] == "FAIL", result
    assert result["final_result"]["payment_decision"] == "BLOCK", result
    assert result["final_result"]["transfer_amount"] == 0, result
    assert result["final_result"]["transfer_status"] == "BLOCKED_POLICY_MISMATCH", result

