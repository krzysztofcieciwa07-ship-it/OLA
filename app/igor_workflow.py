"""Independent verifier for dispatcher-bound NINA workflow DAG evidence."""
import hashlib
import json
import re
import uuid

from .igor_evidence_verifier import verify_chain, trusted_record


_SUPPORTED_TOOLS = frozenset({
    "safe_expression",
    "local_mcp_tool_registry.sha256",
    "llm_agent",
})
_HASH = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


def _hash(value):
    material = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _result(status, reason, **kw):
    return {"status": status, "reason": reason, **kw}


def _valid_effect_id(value):
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _verify_dispatcher_dag_records(
    records, *, tenant_id, run_id, expected_commit=None,
    require_overlap=False, expected_provider=None,
):
    """Verify source-bound planner and node effects from the full tenant chain."""
    if not isinstance(records, (list, tuple)) or not records:
        return _result("UNKNOWN", "no tenant evidence")
    if not isinstance(tenant_id, str) or not tenant_id:
        return _result("BLOCK", "expected tenant is invalid")
    if not isinstance(run_id, str) or not run_id:
        return _result("BLOCK", "expected run id is invalid")
    try:
        if any(row.get("tenant_id") != tenant_id for row in records):
            return _result("BLOCK", "tenant provenance mismatch")
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            return _result("BLOCK", "tenant chain " + chain_reason)
        if expected_commit is not None and (
            not isinstance(expected_commit, str)
            or _COMMIT.fullmatch(expected_commit) is None
        ):
            return _result("BLOCK", "expected source commit is malformed")

        relevant = []
        for row in records:
            record_type = row.get("record_type")
            if not isinstance(record_type, str) or not record_type.startswith(("workflow.", "task.")):
                continue
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                return _result("BLOCK", "trusted workflow event is not an object")
            if payload.get("run_id") == run_id:
                if not trusted_record(row):
                    return _result("BLOCK", "legacy or untrusted workflow producer")
                if payload.get("event") != record_type:
                    return _result("BLOCK", "event type mismatch")
                relevant.append((row, payload))
        if not relevant:
            return _result("UNKNOWN", "run evidence missing")

        plan_positions = [
            index for index, (_row, event) in enumerate(relevant)
            if event.get("event") == "workflow.planned"
        ]
        if len(plan_positions) != 1:
            return _result("BLOCK", "workflow requires exactly one plan event")
        plan_index = plan_positions[0]
        planner_events = relevant[:plan_index]
        if (
            len(planner_events) < 2 or len(planner_events) > 6
            or len(planner_events) % 2 != 0
        ):
            return _result("BLOCK", "dispatcher-bound planner lifecycle is missing or malformed")

        planner_effect_ids = set()
        planner_response_ids = set()
        completed_planner = []
        for offset in range(0, len(planner_events), 2):
            started_row, started = planner_events[offset]
            completed_row, completed = planner_events[offset + 1]
            expected_attempt = offset // 2 + 1
            if (
                started_row["record_type"] != "workflow.planner.started"
                or completed_row["record_type"] != "workflow.planner.completed"
                or started_row["seq"] >= completed_row["seq"]
            ):
                return _result("BLOCK", "planner lifecycle event order is invalid")
            effect_id = started.get("effect_id")
            if (
                type(started.get("attempt")) is not int
                or started["attempt"] != expected_attempt
                or type(completed.get("attempt")) is not int
                or completed["attempt"] != expected_attempt
                or started.get("capability") != "llm_agent"
                or completed.get("capability") != "llm_agent"
                or started.get("agent") != "nina_dag_planner"
                or completed.get("agent") != "nina_dag_planner"
                or completed.get("effect_id") != effect_id
                or not _valid_effect_id(effect_id)
                or effect_id in planner_effect_ids
                or not isinstance(started.get("input_digest"), str)
                or not _HASH.fullmatch(started["input_digest"])
                or completed.get("input_digest") != started.get("input_digest")
            ):
                return _result("BLOCK", "planner capability effect pairing is invalid")
            if (
                completed.get("invocation_type") != "real_llm"
                or not all(
                    isinstance(completed.get(key), str) and completed[key].strip()
                    for key in ("provider", "model", "response_id")
                )
                or completed.get("response_id") in planner_response_ids
                or not isinstance(completed.get("output_digest"), str)
                or not _HASH.fullmatch(completed["output_digest"])
            ):
                return _result("BLOCK", "planner response provenance is incomplete")
            prompt_digest = completed.get("prompt_digest")
            if prompt_digest is not None and (
                not isinstance(prompt_digest, str) or not _HASH.fullmatch(prompt_digest)
            ):
                return _result("BLOCK", "planner prompt digest is malformed")
            planner_effect_ids.add(effect_id)
            planner_response_ids.add(completed["response_id"])
            completed_planner.append(completed)

        plan_row, plan_event = relevant[plan_index]
        plan = plan_event.get("nodes")
        if (
            not isinstance(plan, list)
            or not 1 <= len(plan) <= 16
            or _hash(plan) != plan_event.get("plan_digest")
        ):
            return _result("BLOCK", "invalid plan digest or size")
        allowed_tools = plan_event.get("allowed_tools")
        if (
            not isinstance(allowed_tools, list)
            or not allowed_tools
            or len(set(allowed_tools)) != len(allowed_tools)
            or any(not isinstance(tool, str) or tool not in _SUPPORTED_TOOLS for tool in allowed_tools)
            or "llm_agent" not in allowed_tools
            or plan_event.get("allowed_tools_digest") != _hash(allowed_tools)
        ):
            return _result("BLOCK", "workflow allowed capability set is invalid")
        task_digest = plan_event.get("task_digest")
        requester_id = plan_event.get("requester_id")
        commit = plan_event.get("commit")
        if (
            not isinstance(task_digest, str) or not _HASH.fullmatch(task_digest)
            or not isinstance(requester_id, str) or not requester_id.strip()
            or not isinstance(commit, str) or not _COMMIT.fullmatch(commit)
            or (expected_commit is not None and commit != expected_commit)
        ):
            return _result("BLOCK", "workflow task, requester or source binding is invalid")

        for _row, event in planner_events:
            if (
                event.get("tenant_id") != tenant_id
                or event.get("requester_id") != requester_id
                or event.get("commit") != commit
                or event.get("task_digest") != task_digest
                or event.get("allowed_tools") != allowed_tools
                or event.get("allowed_tools_digest") != plan_event.get("allowed_tools_digest")
            ):
                return _result("BLOCK", "planner lifecycle context binding mismatch")

        provenance = plan_event.get("planner")
        final_planner = completed_planner[-1]
        if (
            not isinstance(provenance, dict)
            or type(provenance.get("attempts")) is not int
            or provenance["attempts"] != len(completed_planner)
            or provenance.get("provider") != final_planner.get("provider")
            or provenance.get("model") != final_planner.get("model")
            or provenance.get("response_id") != final_planner.get("response_id")
            or provenance.get("prompt_digest") != final_planner.get("prompt_digest")
        ):
            return _result("BLOCK", "planner summary does not match final dispatched planner effect")

        nodes = {}
        for node in plan:
            if not isinstance(node, dict) or set(node) != {"id", "tool", "task", "needs"}:
                return _result("BLOCK", "malformed DAG node")
            nid, needs = node["id"], node["needs"]
            if not isinstance(nid, str) or nid in nodes or not isinstance(needs, list):
                return _result("BLOCK", "duplicate node or invalid dependencies")
            if (
                not isinstance(node["tool"], str)
                or node["tool"] not in allowed_tools
                or not isinstance(node["task"], str)
                or not node["task"].strip()
                or len(node["task"]) > 1000
            ):
                return _result("BLOCK", "malformed or unrequested DAG tool/task")
            if any(not isinstance(dep, str) for dep in needs) or len(set(needs)) != len(needs):
                return _result("BLOCK", "invalid dependency list")
            nodes[nid] = node
        if any(
            dep not in nodes or dep == nid
            for nid, node in nodes.items() for dep in node["needs"]
        ):
            return _result("BLOCK", "unresolvable dependencies")

        starts, authorized, finishes = {}, {}, {}
        used_effect_ids = set(planner_effect_ids)
        response_ids = set(planner_response_ids)
        terminal = None
        for index, (row, event) in enumerate(relevant[plan_index + 1:], start=plan_index + 1):
            if (
                event.get("tenant_id") != tenant_id
                or event.get("requester_id") != requester_id
                or event.get("planner") != provenance
                or event.get("commit") != commit
                or event.get("task_digest") != task_digest
                or event.get("allowed_tools") != allowed_tools
                or event.get("allowed_tools_digest") != plan_event.get("allowed_tools_digest")
            ):
                return _result("BLOCK", "workflow event context binding mismatch")
            if terminal is not None:
                return _result("BLOCK", "event after terminal state")
            kind = event.get("event")
            nid = event.get("node_id")
            if kind == "task.started":
                if nid not in nodes or nid in starts:
                    return _result("BLOCK", "unknown or duplicate task start")
                if any(dep not in finishes for dep in nodes[nid]["needs"]):
                    return _result("BLOCK", "dependency not completed before start")
                deps = {dep: finishes[dep]["output"] for dep in nodes[nid]["needs"]}
                if event.get("input_digest") != _hash({"task": nodes[nid]["task"], "deps": deps}):
                    return _result("BLOCK", "input digest mismatch")
                starts[nid] = event
            elif kind == "task.authorized":
                if nid not in starts or nid in authorized:
                    return _result("BLOCK", "authorization without unique task start")
                node = nodes[nid]
                effect_id = event.get("effect_id")
                if (
                    event.get("capability") != node["tool"]
                    or event.get("tool") != node["tool"]
                    or event.get("input_digest") != starts[nid].get("input_digest")
                    or not _valid_effect_id(effect_id)
                    or effect_id in used_effect_ids
                ):
                    return _result("BLOCK", "dispatcher authorization does not match planned node")
                authorized[nid] = event
                used_effect_ids.add(effect_id)
            elif kind == "task.completed":
                if nid not in authorized or nid in finishes:
                    return _result("BLOCK", "completion without dispatcher authorization")
                if event.get("effect_id") != authorized[nid].get("effect_id"):
                    return _result("BLOCK", "task completion effect id does not match authorization")
                if _hash(event.get("output")) != event.get("output_digest"):
                    return _result("BLOCK", "output digest mismatch")
                begun, ended = event.get("worker_started_ns"), event.get("worker_finished_ns")
                if (
                    type(begun) is not int or type(ended) is not int or begun >= ended
                ):
                    return _result("BLOCK", "missing or invalid measured worker interval")
                if nodes[nid]["tool"] == "llm_agent":
                    output = event.get("output")
                    if (
                        not isinstance(output, dict)
                        or not all(
                            isinstance(output.get(key), str) and output[key].strip()
                            for key in ("output", "provider", "model", "response_id")
                        )
                    ):
                        return _result("BLOCK", "LLM provenance missing")
                    if expected_provider and output["provider"] != expected_provider:
                        return _result("BLOCK", "LLM provider mismatch")
                    if output["response_id"] in response_ids:
                        return _result("BLOCK", "duplicate LLM response ID")
                    response_ids.add(output["response_id"])
                finishes[nid] = event
            elif kind == "task.failed":
                if nid in authorized and event.get("effect_id") != authorized[nid].get("effect_id"):
                    return _result("BLOCK", "task failure effect id does not match authorization")
                return _result("BLOCK", "workflow node execution failed")
            elif kind in ("workflow.completed", "workflow.failed"):
                if index != len(relevant) - 1:
                    return _result("BLOCK", "early terminal state")
                terminal = event
            else:
                return _result("BLOCK", "unexpected event")

        if terminal is None or terminal.get("event") != "workflow.completed":
            return _result("BLOCK", "workflow did not complete")
        if (
            set(starts) != set(nodes)
            or set(authorized) != set(nodes)
            or set(finishes) != set(nodes)
            or terminal.get("status") != "COMPLETED_UNVERIFIED"
            or terminal.get("completed") != sorted(nodes)
            or terminal.get("failed") != {}
            or terminal.get("skipped") != []
        ):
            return _result("BLOCK", "terminal summary mismatch or incomplete nodes")

        overlap = 0
        llm_ids = [nid for nid, node in nodes.items() if node["tool"] == "llm_agent"]
        for left_index, left_id in enumerate(llm_ids):
            for right_id in llm_ids[left_index + 1:]:
                if (
                    left_id in nodes[right_id]["needs"]
                    or right_id in nodes[left_id]["needs"]
                ):
                    continue
                left, right = finishes[left_id], finishes[right_id]
                overlap = max(
                    overlap,
                    min(left["worker_finished_ns"], right["worker_finished_ns"])
                    - max(left["worker_started_ns"], right["worker_started_ns"]),
                )
        if require_overlap and overlap <= 0:
            return _result("BLOCK", "real LLM execution intervals did not overlap", overlap_ns=overlap)
        chain_tip = records[-1]["record_hash"]
        report_digest = _hash({
            "tenant_id": tenant_id,
            "run_id": run_id,
            "chain_tip": chain_tip,
            "plan_digest": plan_event["plan_digest"],
            "planner_response_ids": sorted(planner_response_ids),
            "completed": sorted(finishes),
            "authorized": sorted(authorized),
            "overlap_ns": overlap,
        })
        return _result(
            "VERIFIED",
            "dispatcher-bound planner, node effects and full tenant chain verified",
            verified_nodes=len(finishes),
            evidence_count=len(relevant),
            chain_tip=chain_tip,
            plan_digest=plan_event["plan_digest"],
            overlap_ns=overlap,
            report_digest=report_digest,
            trust_scope="FULL_TENANT_CHAIN_AND_DISPATCHER_BOUND_WORKFLOW_EFFECTS",
        )
    except (TypeError, KeyError, ValueError, IndexError, AttributeError, OverflowError):
        return _result("BLOCK", "malformed evidence")



def verify_dag_records(
    records, *, tenant_id, run_id, expected_commit=None,
    require_overlap=False, expected_provider=None,
    require_dispatcher_evidence=False,
):
    """Verify NINA's dispatcher lifecycle or preserve the legacy DAG reader.

    NINA production routes explicitly require dispatcher evidence. Other
    internal DAG producers retain their existing evidence contract until
    they are migrated independently; they never get to use the NINA route.
    """
    verifier = (
        _verify_dispatcher_dag_records
        if require_dispatcher_evidence
        else _verify_legacy_dag_records
    )
    return verifier(
        records, tenant_id=tenant_id, run_id=run_id,
        expected_commit=expected_commit, require_overlap=require_overlap,
        expected_provider=expected_provider,
    )


def _verify_legacy_dag_records(records, *, tenant_id, run_id, expected_commit=None,
                                require_overlap=False, expected_provider=None):
    if not records:
        return _result("UNKNOWN", "no tenant evidence")
    try:
        if any(row.get("tenant_id") != tenant_id for row in records):
            return _result("BLOCK", "tenant provenance mismatch")
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            return _result("BLOCK", "tenant chain " + chain_reason)
        relevant = []
        for row in records:
            # Validate the complete hash chain, but never parse untrusted
            # customer payload shapes as privileged workflow trace events.
            if not row["record_type"].startswith(("workflow.", "task.")):
                continue
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                return _result("BLOCK", "trusted workflow event is not an object")
            if payload.get("run_id") == run_id:
                if not trusted_record(row):
                    return _result("BLOCK", "legacy or untrusted workflow producer")
                if payload.get("event") != row["record_type"]:
                    return _result("BLOCK", "event type mismatch")
                relevant.append(payload)
        if not relevant:
            return _result("UNKNOWN", "run evidence missing")
        plan_event = relevant[0]
        if plan_event.get("event") != "workflow.planned":
            return _result("BLOCK", "missing plan")
        plan = plan_event.get("nodes")
        if not isinstance(plan, list) or not 1 <= len(plan) <= 16 or _hash(plan) != plan_event.get("plan_digest"):
            return _result("BLOCK", "invalid plan digest or size")
        nodes = {}
        for node in plan:
            if not isinstance(node, dict) or set(node) != {"id", "tool", "task", "needs"}:
                return _result("BLOCK", "malformed DAG node")
            nid, needs = node["id"], node["needs"]
            if not isinstance(nid, str) or nid in nodes or not isinstance(needs, list):
                return _result("BLOCK", "duplicate node or invalid dependencies")
            if not isinstance(node["tool"], str) or not isinstance(node["task"], str):
                return _result("BLOCK", "malformed DAG tool/task")
            if any(not isinstance(dep, str) for dep in needs) or len(set(needs)) != len(needs):
                return _result("BLOCK", "invalid dependency list")
            nodes[nid] = node
        if any(dep not in nodes or dep == nid for nid, node in nodes.items() for dep in node["needs"]):
            return _result("BLOCK", "unresolvable dependencies")
        starts, finishes, response_ids = {}, {}, set()
        terminal = None
        for index, event in enumerate(relevant):
            if event.get("requester_id") != plan_event.get("requester_id"):
                return _result("BLOCK", "requester mismatch")
            if event.get("planner") != plan_event.get("planner"):
                return _result("BLOCK", "planner provenance mismatch")
            if event.get("commit") != plan_event.get("commit"):
                return _result("BLOCK", "run commit mismatch")
            if expected_commit and event.get("commit") != expected_commit:
                return _result("BLOCK", "expected commit mismatch")
            if index == 0:
                continue
            if terminal is not None:
                return _result("BLOCK", "event after terminal state")
            kind, nid = event.get("event"), event.get("node_id")
            if kind == "task.started":
                if nid not in nodes or nid in starts:
                    return _result("BLOCK", "unknown or duplicate task start")
                if any(dep not in finishes for dep in nodes[nid]["needs"]):
                    return _result("BLOCK", "dependency not completed before start")
                deps = {dep: finishes[dep]["output"] for dep in nodes[nid]["needs"]}
                if event.get("input_digest") != _hash({"task": nodes[nid]["task"], "deps": deps}):
                    return _result("BLOCK", "input digest mismatch")
                starts[nid] = event
            elif kind == "task.completed":
                if nid not in starts or nid in finishes:
                    return _result("BLOCK", "completion without unique start")
                if _hash(event.get("output")) != event.get("output_digest"):
                    return _result("BLOCK", "output digest mismatch")
                begun, ended = event.get("worker_started_ns"), event.get("worker_finished_ns")
                if (not isinstance(begun, int) or isinstance(begun, bool)
                        or not isinstance(ended, int) or isinstance(ended, bool)
                        or begun >= ended):
                    return _result("BLOCK", "missing or invalid measured worker interval")
                if nodes[nid]["tool"] == "llm_agent":
                    output = event.get("output")
                    if (not isinstance(output, dict) or not all(
                            isinstance(output.get(key), str) and bool(output[key])
                            for key in ("output", "provider", "model", "response_id"))):
                        return _result("BLOCK", "LLM provenance missing")
                    if expected_provider and output["provider"] != expected_provider:
                        return _result("BLOCK", "LLM provider mismatch")
                    if output["response_id"] in response_ids:
                        return _result("BLOCK", "duplicate LLM response ID")
                    response_ids.add(output["response_id"])
                finishes[nid] = event
            elif kind in ("workflow.completed", "workflow.failed"):
                if index != len(relevant) - 1:
                    return _result("BLOCK", "early terminal state")
                terminal = event
            else:
                return _result("BLOCK", "unexpected event")
        if terminal is None or terminal["event"] != "workflow.completed":
            return _result("BLOCK", "workflow did not complete")
        if (set(starts) != set(nodes) or set(finishes) != set(nodes)
                or terminal.get("status") != "COMPLETED_UNVERIFIED"
                or terminal.get("completed") != sorted(nodes)
                or terminal.get("failed") != {} or terminal.get("skipped") != []):
            return _result("BLOCK", "terminal summary mismatch or incomplete nodes")
        overlap = 0
        llm_ids = [nid for nid, node in nodes.items() if node["tool"] == "llm_agent"]
        for index, a in enumerate(llm_ids):
            for b in llm_ids[index+1:]:
                if a in nodes[b]["needs"] or b in nodes[a]["needs"]:
                    continue
                left, right = finishes[a], finishes[b]
                overlap = max(overlap, min(left["worker_finished_ns"], right["worker_finished_ns"])
                              - max(left["worker_started_ns"], right["worker_started_ns"]))
        if require_overlap and overlap <= 0:
            return _result("BLOCK", "real LLM execution intervals did not overlap", overlap_ns=overlap)
        chain_tip = records[-1]["record_hash"]
        report_digest = _hash({"tenant_id": tenant_id, "run_id": run_id, "chain_tip": chain_tip,
                               "plan_digest": plan_event["plan_digest"], "completed": sorted(finishes),
                               "overlap_ns": overlap})
        return _result("VERIFIED", "captured DAG events and full tenant chain consistent",
                       verified_nodes=len(finishes), evidence_count=len(relevant),
                       chain_tip=chain_tip, plan_digest=plan_event["plan_digest"],
                       overlap_ns=overlap, report_digest=report_digest,
                       trust_scope="LOCAL_HASH_CHAIN_AND_CAPTURED_RUNTIME_EVENTS")
    except (TypeError, KeyError, ValueError, IndexError, AttributeError, OverflowError):
        return _result("BLOCK", "malformed evidence")
