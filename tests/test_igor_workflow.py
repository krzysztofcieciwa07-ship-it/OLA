import json
import uuid

from app.hashchain import canonical_json, compute_record_hash, compute_record_hash_v2, sealed_payload_json, EVIDENCE_META_KEY
from app.igor_workflow import verify_dag_records, _hash
from app.workflow_engine import validate_plan


def proof():
    run_id = "run1"
    tenant_id = "tenant"
    requester_id = "person1"
    commit = "a" * 40
    goal_digest = "b" * 64
    allowed_tools = ["llm_agent", "safe_expression"]
    allowed_tools_digest = _hash(allowed_tools)
    planner = {
        "provider": "ollama",
        "model": "qwen",
        "response_id": "plan-response",
        "prompt_digest": "c" * 64,
        "attempts": 1,
    }
    nodes_data = [
        {"id": "alpha", "tool": "llm_agent", "task": "one", "needs": []},
        {"id": "beta", "tool": "llm_agent", "task": "two", "needs": []},
        {"id": "join", "tool": "safe_expression", "task": "2+2",
         "needs": ["alpha", "beta"]},
    ]
    nodes = validate_plan({"nodes": nodes_data}, allowed_tools=set(allowed_tools))
    base = {
        "run_id": run_id, "tenant_id": tenant_id, "requester_id": requester_id,
        "commit": commit, "task_digest": goal_digest,
        "allowed_tools": allowed_tools, "allowed_tools_digest": allowed_tools_digest,
    }
    events = []
    planner_effect_id = str(uuid.uuid4())
    planner_input_digest = "d" * 64
    events.append({
        **base,
        "event": "workflow.planner.started",
        "attempt": 1, "effect_id": planner_effect_id,
        "capability": "llm_agent", "agent": "nina_dag_planner",
        "input_digest": planner_input_digest,
    })
    events.append({
        **base,
        "event": "workflow.planner.completed",
        "attempt": 1, "effect_id": planner_effect_id,
        "capability": "llm_agent", "agent": "nina_dag_planner",
        "input_digest": planner_input_digest, "invocation_type": "real_llm",
        "provider": "ollama", "model": "qwen",
        "response_id": "plan-response", "prompt_digest": "c" * 64,
        "output_digest": "e" * 64,
    })
    events.append({
        **base,
        "event": "workflow.planned",
        "planner": planner, "nodes": nodes_data, "plan_digest": _hash(nodes_data),
    })

    results = {}
    next_clock = 100
    for node in nodes:
        deps = {dep: results[dep] for dep in node.needs}
        input_digest = _hash({"task": node.task, "deps": deps})
        events.append({
            **base, "planner": planner,
            "event": "task.started", "node_id": node.id, "input_digest": input_digest,
        })
        effect_id = str(uuid.uuid4())
        events.append({
            **base, "planner": planner,
            "event": "task.authorized", "node_id": node.id,
            "capability": node.tool, "tool": node.tool,
            "effect_id": effect_id, "input_digest": input_digest,
        })
        begun = next_clock
        ended = begun + 10
        next_clock += 20
        if node.tool == "llm_agent":
            output = {
                "output": node.id, "provider": "ollama",
                "model": "qwen", "response_id": f"worker-{node.id}",
            }
        else:
            output = "4"
        results[node.id] = output
        events.append({
            **base, "planner": planner,
            "event": "task.completed", "node_id": node.id,
            "effect_id": effect_id,
            "output": output, "output_digest": _hash(output),
            "worker_started_ns": begun, "worker_finished_ns": ended,
        })
    events.append({
        **base, "planner": planner,
        "event": "workflow.completed",
        "status": "COMPLETED_UNVERIFIED",
        "completed": sorted(item["id"] for item in nodes_data),
        "failed": {}, "skipped": [],
    })
    return rehash(events)


def rehash(events):
    records = []
    prev = "0" * 64
    for seq, event in enumerate(events):
        event = dict(event)
        event.pop(EVIDENCE_META_KEY, None)
        producer = "tenant_api" if event["event"] == "customer.proof" else "ola_runtime"
        raw = sealed_payload_json(event["event"], event, producer=producer)
        current = compute_record_hash_v2("tenant", seq, prev, event["event"], producer, raw)
        records.append({
            "tenant_id": "tenant", "seq": seq, "prev_hash": prev,
            "record_hash": current, "record_type": event["event"],
            "payload_json": raw,
        })
        prev = current
    return records


def check(records, **kwargs):
    return verify_dag_records(
        records, tenant_id="tenant", run_id="run1",
        expected_commit="a" * 40, require_dispatcher_evidence=True, **kwargs,
    )


def test_standalone_verifier_recomputes_full_trace():
    report = check(proof())
    assert report["status"] == "VERIFIED", report
    assert report["verified_nodes"] == 3
    assert report["report_digest"]


def test_tamper_breaks_chain_even_when_execution_claims_success():
    evidence = proof()
    evidence[2]["payload_json"] = "{}"
    assert check(evidence)["status"] == "BLOCK"


def test_missing_terminal_is_blocked():
    evidence = proof()[:-1]
    assert check(evidence)["status"] == "BLOCK"


def test_fake_timing_rejected_even_after_rehash():
    events = [json.loads(row["payload_json"]) for row in proof()]
    for event in events:
        if event["event"] == "task.completed":
            event["worker_finished_ns"] = event["worker_started_ns"]
    assert check(rehash(events))["status"] == "BLOCK"


def test_wrong_commit_and_missing_run_block():
    assert verify_dag_records(
        proof(), tenant_id="tenant", run_id="run1",
        expected_commit="b" * 40,
    )["status"] == "BLOCK"
    assert verify_dag_records(
        proof(), tenant_id="tenant", run_id="other",
    )["status"] == "UNKNOWN"


def test_missing_node_or_duplicate_response_rejected():
    events = [json.loads(row["payload_json"]) for row in proof()]
    values = [
        event for event in events
        if event["event"] == "task.completed" and isinstance(event.get("output"), dict)
    ]
    values[1]["output"]["response_id"] = values[0]["output"]["response_id"]
    values[1]["output_digest"] = _hash(values[1]["output"])
    assert check(rehash(events))["status"] == "BLOCK"


def test_customer_evidence_with_matching_run_id_does_not_poison_dag_verification():
    events = [json.loads(row["payload_json"]) for row in proof()]
    events.insert(-1, {
        "event": "customer.proof", "run_id": "run1",
        "note": "unrelated user evidence",
    })
    report = check(rehash(events))
    assert report["status"] == "VERIFIED", report
    assert report["evidence_count"] == len(events) - 1


def test_unexpected_internal_workflow_event_remains_blocked():
    events = [json.loads(row["payload_json"]) for row in proof()]
    events.insert(-1, {
        "event": "workflow.unexpected", "run_id": "run1",
        "requester_id": "person1",
        "planner": {
            "provider": "ollama", "model": "qwen",
            "response_id": "plan-response", "prompt_digest": "c" * 64,
            "attempts": 1,
        },
        "commit": "a" * 40,
    })
    assert check(rehash(events))["status"] == "BLOCK"


def test_v1_forged_customer_trace_never_promotes_to_trusted_workflow():
    legacy = []
    prev = "0" * 64
    for seq, row in enumerate(proof()):
        payload = json.loads(row["payload_json"])
        payload.pop(EVIDENCE_META_KEY)
        raw = canonical_json(payload)
        digest = compute_record_hash("tenant", seq, prev, raw)
        legacy.append({
            **row, "seq": seq, "prev_hash": prev,
            "record_hash": digest, "payload_json": raw,
        })
        prev = digest
    assert check(legacy)["status"] == "BLOCK"


def test_v2_type_tamper_is_detected_even_when_hash_is_unchanged():
    from app.hashchain import verify_chain
    forged = proof()
    forged[0]["record_type"] = "customer.proof"
    assert verify_chain(forged) == (False, "record type or producer binding mismatch")
    assert check(forged)["status"] == "BLOCK"


def test_new_nina_route_requires_dispatcher_evidence_but_legacy_dag_remains_compatible():
    from app.igor_workflow import verify_dag_records
    from app.hashchain import sealed_payload_json, compute_record_hash_v2

    tenant = "legacy-internal"
    run_id = "legacy-run"
    plan = [{"id": "reader", "tool": "safe_expression", "task": "2+2", "needs": []}]
    events = [
        {"event": "workflow.planned", "run_id": run_id, "requester_id": "u1",
         "planner": {"provider": "test", "model": "legacy", "response_id": "plan"},
         "commit": "legacy-test-sha", "nodes": plan,
         "plan_digest": _hash(plan)},
        {"event": "task.started", "run_id": run_id, "requester_id": "u1",
         "planner": {"provider": "test", "model": "legacy", "response_id": "plan"},
         "commit": "legacy-test-sha", "node_id": "reader",
         "input_digest": _hash({"task": "2+2", "deps": {}})},
        {"event": "task.completed", "run_id": run_id, "requester_id": "u1",
         "planner": {"provider": "test", "model": "legacy", "response_id": "plan"},
         "commit": "legacy-test-sha", "node_id": "reader",
         "output": "4", "output_digest": _hash("4"),
         "worker_started_ns": 10, "worker_finished_ns": 20},
        {"event": "workflow.completed", "run_id": run_id, "requester_id": "u1",
         "planner": {"provider": "test", "model": "legacy", "response_id": "plan"},
         "commit": "legacy-test-sha", "status": "COMPLETED_UNVERIFIED",
         "completed": ["reader"], "failed": {}, "skipped": []},
    ]
    records = []
    previous = "0" * 64
    for seq, payload in enumerate(events):
        record_type = payload["event"]
        payload_json = sealed_payload_json(record_type, payload)
        record_hash = compute_record_hash_v2(
            tenant, seq, previous, record_type, "ola_runtime", payload_json,
        )
        records.append({
            "tenant_id": tenant, "seq": seq, "prev_hash": previous,
            "record_hash": record_hash, "record_type": record_type,
            "payload_json": payload_json,
        })
        previous = record_hash

    legacy = verify_dag_records(
        records, tenant_id=tenant, run_id=run_id, expected_commit="legacy-test-sha",
    )
    strict = verify_dag_records(
        records, tenant_id=tenant, run_id=run_id,
        expected_commit="legacy-test-sha", require_dispatcher_evidence=True,
    )
    assert legacy["status"] == "VERIFIED", legacy
    assert strict["status"] == "BLOCK", strict

def test_task_completion_must_bind_the_exact_authorized_effect_id():
    events = [json.loads(row["payload_json"]) for row in proof()]
    authorized = next(event for event in events if event["event"] == "task.authorized")
    completed = next(
        event for event in events
        if event["event"] == "task.completed"
        and event["node_id"] == authorized["node_id"]
    )
    completed["effect_id"] = str(uuid.uuid4())

    report = check(rehash(events))
    assert report["status"] == "BLOCK", report


def test_node_effect_id_must_not_reuse_a_planner_effect_id():
    events = [json.loads(row["payload_json"]) for row in proof()]
    planner_start = next(
        event for event in events if event["event"] == "workflow.planner.started"
    )
    node_authorization = next(
        event for event in events if event["event"] == "task.authorized"
    )
    node_completion = next(
        event for event in events
        if event["event"] == "task.completed"
        and event["node_id"] == node_authorization["node_id"]
    )
    reused_effect_id = planner_start["effect_id"]
    node_authorization["effect_id"] = reused_effect_id
    node_completion["effect_id"] = reused_effect_id

    report = check(rehash(events))
    assert report["status"] == "BLOCK", report
