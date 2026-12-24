import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import {
  buildEvidenceBundle,
  serializeEvidenceBundle,
  verifyEvidenceBundle,
} from "../../web/evidence-control-room.mjs";

const hash = (char) => char.repeat(64);

function fixture() {
  const runResponse = {
    run_id: "run-391",
    task: "Calculate 17 * 23 and return the exact result.",
    status: "COMPLETED_UNVERIFIED",
    provenance: {
      source_commit: "a".repeat(40),
      provider: "ollama",
      model: "qwen2.5:0.5b-instruct",
      invocation_type: "real_llm",
      llm_invocations: 6,
      response_ids: ["r1", "r2", "r3", "r4", "r5", "r6"],
    },
    nina: { status: "VERIFIED" },
    igor: { status: "VERIFIED", checks: { chain: true, run_binding: true } },
    replay_verification: {
      status: "VERIFIED",
      scope: "same_process",
      not_established: ["isolated_agent_processes"],
    },
    policy: { status: "VERIFIED" },
    human_gate: { status: "BLOCK" },
    status_fields: {
      HUMAN_GATE: "REVIEW",
      EXECUTION_ALLOWED: "REVIEW",
    },
    decision_report: {
      report_sha256: hash("c"),
      evidence_ids: ["evidence-1", "evidence-2"],
    },
  };
  const makeRecord = (id, seq, value) => {
    const payload = { run_id: "run-391", value };
    const payload_json = JSON.stringify(payload);
    return {
      id,
      tenant_id: "tenant-1",
      seq,
      record_type: seq === 0 ? "run.start" : "provenance.runtime",
      payload_json,
      payload,
      prev_hash: hash(seq === 0 ? "0" : "1"),
      record_hash: hash(seq === 0 ? "2" : "3"),
    };
  };
  return {
    runResponse,
    evidenceRecords: [
      makeRecord("evidence-1", 0, "start"),
      makeRecord("evidence-2", 1, "391"),
    ],
  };
}

test("bundle preserves exact payloads, run metadata, verification and tenant binding", () => {
  const { runResponse, evidenceRecords } = fixture();
  const bundle = buildEvidenceBundle({
    runResponse,
    evidenceRecords,
    exportedAt: "2026-12-24T00:00:00.000Z",
  });

  assert.equal(bundle.schema, "ola.evidence-bundle/v1");
  assert.equal(bundle.run.id, "run-391");
  assert.equal(bundle.run.tenant_id, "tenant-1");
  assert.equal(bundle.run.source_commit, "a".repeat(40));
  assert.equal(bundle.run.provider, "ollama");
  assert.equal(bundle.run.model, "qwen2.5:0.5b-instruct");
  assert.equal(bundle.run.llm_invocations, 6);
  assert.deepEqual(bundle.run.response_ids, ["r1", "r2", "r3", "r4", "r5", "r6"]);
  assert.equal(bundle.verification.igor, "VERIFIED");
  assert.equal(bundle.verification.human_gate_state, "REVIEW");
  assert.equal(bundle.verification.external_actions, "NOT_AUTHORIZED");
  assert.equal(bundle.evidence[0].payload_json, evidenceRecords[0].payload_json);
  assert.equal(bundle.evidence[1].payload_json, evidenceRecords[1].payload_json);
});

test("bundle derives source commit and task from provenance.runtime when response omits them", () => {
  const { runResponse, evidenceRecords } = fixture();
  delete runResponse.task;
  delete runResponse.task_text;
  delete runResponse.source_commit;
  delete runResponse.provenance.source_commit;
  delete runResponse.provenance.commit;
  evidenceRecords[1].record_type = "provenance.runtime";
  evidenceRecords[1].payload = {
    run_id: "run-391",
    result: "391",
    source_commit: "b".repeat(40),
    task: "recovered from provenance",
  };
  evidenceRecords[1].payload_json = JSON.stringify(evidenceRecords[1].payload);

  const bundle = buildEvidenceBundle({ runResponse, evidenceRecords });
  assert.equal(bundle.run.source_commit, "b".repeat(40));
  assert.equal(bundle.run.task, "recovered from provenance");
});

test("bundle fails closed on missing, duplicate, extra or wrong-run evidence", () => {
  const base = fixture();
  assert.throws(() => buildEvidenceBundle({
    ...base, evidenceRecords: base.evidenceRecords.slice(0, 1),
  }), /coverage is incomplete/);
  assert.throws(() => buildEvidenceBundle({
    ...base, evidenceRecords: [base.evidenceRecords[0], base.evidenceRecords[0]],
  }), /Duplicate evidence/);
  assert.throws(() => buildEvidenceBundle({
    ...base, evidenceRecords: [...base.evidenceRecords, { ...base.evidenceRecords[0], id: "extra" }],
  }), /coverage is incomplete/);
  const wrongRun = fixture();
  wrongRun.evidenceRecords[0].payload_json = JSON.stringify({ run_id: "different-run" });
  wrongRun.evidenceRecords[0].payload = { run_id: "different-run" };
  assert.throws(() => buildEvidenceBundle(wrongRun), /not bound to this run/);
});

test("bundle fails closed on mixed tenants, missing payload, malformed hashes and invalid sequences", () => {
  let x = fixture();
  x.evidenceRecords[1].tenant_id = "tenant-2";
  assert.throws(() => buildEvidenceBundle(x), /Mixed tenant/);

  x = fixture();
  delete x.evidenceRecords[0].payload_json;
  assert.throws(() => buildEvidenceBundle(x), /Missing exact payload_json/);

  x = fixture();
  x.evidenceRecords[0].record_hash = "not-a-hash";
  assert.throws(() => buildEvidenceBundle(x), /Malformed record hash/);

  x = fixture();
  x.evidenceRecords[0].seq = -1;
  assert.throws(() => buildEvidenceBundle(x), /Invalid evidence sequence/);
});

test("manifest verifies unchanged bundle and detects tampering", async () => {
  const { runResponse, evidenceRecords } = fixture();
  const bundle = buildEvidenceBundle({ runResponse, evidenceRecords });
  const serialized = await serializeEvidenceBundle(bundle, webcrypto);
  const valid = await verifyEvidenceBundle(serialized, webcrypto);
  assert.equal(valid.valid, true);
  assert.match(valid.digest, /^[a-f0-9]{64}$/);
  const envelope = JSON.parse(serialized);
  assert.equal(envelope.manifest.authenticity, "UNSIGNED_CHECKSUM_ONLY");

  
  envelope.bundle.evidence[0].payload_json += " ";
  const tampered = await verifyEvidenceBundle(JSON.stringify(envelope), webcrypto);
  assert.equal(tampered.valid, false);
  assert.match(tampered.reason, /mismatch/);
});

test("manifest rejects missing, invalid and unsupported digests", async () => {
  const missing = await verifyEvidenceBundle(JSON.stringify({ bundle: {} }), webcrypto);
  assert.equal(missing.valid, false);

  const invalid = await verifyEvidenceBundle(JSON.stringify({
    bundle: {},
    manifest: { algorithm: "SHA-256", digest: "not-a-hash" },
  }), webcrypto);
  assert.equal(invalid.valid, false);

  const unsupported = await verifyEvidenceBundle(JSON.stringify({
    bundle: {},
    manifest: { algorithm: "MD5", digest: hash("a") },
  }), webcrypto);
  assert.equal(unsupported.valid, false);

  const wrongCanonicalization = await verifyEvidenceBundle(JSON.stringify({
    bundle: {},
    manifest: {
      algorithm: "SHA-256",
      digest: hash("a"),
      canonicalization: "RFC8259",
      authenticity: "UNSIGNED_CHECKSUM_ONLY",
    },
  }), webcrypto);
  assert.equal(wrongCanonicalization.valid, false);

  const fakeAuthenticity = await verifyEvidenceBundle(JSON.stringify({
    bundle: {},
    manifest: {
      algorithm: "SHA-256",
      digest: hash("a"),
      canonicalization: "OLA_CANONICAL_JSON_SORTED_KEYS_UTF8_V1",
      authenticity: "DIGITALLY_SIGNED",
    },
  }), webcrypto);
  assert.equal(fakeAuthenticity.valid, false);
});