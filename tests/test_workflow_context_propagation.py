from app.tenant_context import current_tenant_id, tenant_context_scope
from app.workflow_engine import WorkflowEngine, validate_plan


def test_workflow_thread_pool_propagates_signed_tenant_context():
    nodes = validate_plan(
        {"nodes": [{"id": "one", "tool": "test", "task": "read tenant scope", "needs": []}]},
        allowed_tools={"test"},
    )
    observed = []

    def execute(_node, _dependencies):
        observed.append(current_tenant_id())
        return {"tenant_id": current_tenant_id()}

    engine = WorkflowEngine(max_workers=1)
    with tenant_context_scope("tenant-a"):
        first = engine.run(nodes, execute)
    with tenant_context_scope("tenant-b"):
        second = engine.run(nodes, execute)

    assert first["status"] == "COMPLETED_UNVERIFIED"
    assert second["status"] == "COMPLETED_UNVERIFIED"
    assert observed == ["tenant-a", "tenant-b"]
