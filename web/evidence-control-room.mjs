const $ = (selector) => document.querySelector(selector);
const state = {
  runResponse: null,
  evidenceRecords: [],
};

const DEMO_TASK = "Calculate 17 * 23 and return the exact result.";
const REQUESTED_TOOLS = ["safe_expression", "llm_agent"];

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new TypeError("Unsupported JSON value");
    return encoded;
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
  return "{" + keys.map((key) =>
    JSON.stringify(key) + ":" + canonicalJson(value[key])
  ).join(",") + "}";
}

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function requireSubtle(cryptoProvider) {
  if (!cryptoProvider || !cryptoProvider.subtle || typeof cryptoProvider.subtle.digest !== "function") {
    throw new Error("Web Crypto SHA-256 is unavailable");
  }
  return cryptoProvider.subtle;
}

function statusValue(value) {
  if (typeof value === "string" && value.trim()) return value;
  if (value && typeof value === "object" && typeof value.status === "string") return value.status;
  return "UNKNOWN";
}

function validateEvidenceRecords(runResponse, evidenceRecords) {
  if (!runResponse || typeof runResponse !== "object") throw new Error("Missing NINA run response");
  const runId = runResponse.run_id;
  if (typeof runId !== "string" || !runId.trim()) throw new Error("Missing run_id");
  const evidenceIds = runResponse.decision_report?.evidence_ids;
  if (!Array.isArray(evidenceIds) || evidenceIds.length === 0) throw new Error("Decision report has no evidence IDs");
  if (evidenceIds.some((id) => typeof id !== "string" || !id.trim())) throw new Error("Malformed evidence ID");
  if (new Set(evidenceIds).size !== evidenceIds.length) throw new Error("Duplicate evidence IDs");
  if (!Array.isArray(evidenceRecords) || evidenceRecords.length !== evidenceIds.length) {
    throw new Error("Evidence record coverage is incomplete");
  }

  const byId = new Map();
  for (const record of evidenceRecords) {
    if (!record || typeof record !== "object" || typeof record.id !== "string") throw new Error("Malformed evidence record");
    if (byId.has(record.id)) throw new Error("Duplicate evidence records");
    byId.set(record.id, record);
  }
  if (byId.size !== evidenceIds.length || evidenceIds.some((id) => !byId.has(id))) {
    throw new Error("Evidence IDs do not match the decision report exactly");
  }

  const ordered = evidenceIds.map((id) => byId.get(id));
  const tenantId = ordered[0]?.tenant_id;
  if (typeof tenantId !== "string" || !tenantId) throw new Error("Missing evidence tenant binding");

  for (const record of ordered) {
    if (record.tenant_id !== tenantId) throw new Error("Mixed tenant evidence records");
    if (!Number.isSafeInteger(record.seq) || record.seq < 0) throw new Error("Invalid evidence sequence");
    if (typeof record.record_type !== "string" || !record.record_type) throw new Error("Missing evidence record type");
    if (typeof record.payload_json !== "string") throw new Error("Missing exact payload_json");
    if (!/^[a-f0-9]{64}$/i.test(record.prev_hash || "")) throw new Error("Malformed previous hash");
    if (!/^[a-f0-9]{64}$/i.test(record.record_hash || "")) throw new Error("Malformed record hash");

    let rawPayload;
    try {
      rawPayload = JSON.parse(record.payload_json);
    } catch {
      throw new Error("Malformed raw payload_json");
    }
    if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
      throw new Error("Evidence payload must be a JSON object");
    }
    if (rawPayload.run_id !== runId) throw new Error("Evidence record is not bound to this run");
    if (record.payload && canonicalJson(record.payload) !== canonicalJson(rawPayload)) {
      throw new Error("Parsed payload differs from the exact payload_json");
    }
  }
  return { runId, tenantId, ordered };
}

export function buildEvidenceBundle({ runResponse, evidenceRecords, exportedAt = new Date().toISOString() }) {
  const validated = validateEvidenceRecords(runResponse, evidenceRecords);
  const provenance = runResponse.provenance || {};
  const decision = runResponse.decision_report || {};
  const igor = runResponse.igor || {};
  const replay = runResponse.replay_verification || {};
  const humanGate = runResponse.human_gate || {};
  const statusFields = runResponse.status_fields || {};
  const provenanceEvidence = validated.ordered.find(
    (record) => record.record_type === "provenance.runtime"
  );
  let provenancePayload = {};
  if (provenanceEvidence) {
    try {
      provenancePayload = JSON.parse(provenanceEvidence.payload_json);
    } catch {
      throw new Error("provenance.runtime payload is malformed");
    }
  }

  const bundle = {
    schema: "ola.evidence-bundle/v1",
    exported_at: exportedAt,
    run: {
      id: validated.runId,
      tenant_id: validated.tenantId,
      task: runResponse.task || runResponse.task_text || provenancePayload.task || null,
      source_commit: provenance.source_commit || provenance.runtime_commit || provenance.commit || runResponse.source_commit || provenancePayload.source_commit || provenancePayload.commit || null,
      provider: provenance.provider || null,
      model: provenance.model || null,
      invocation_type: provenance.invocation_type || null,
      llm_invocations: provenance.llm_invocations ?? null,
      response_ids: Array.isArray(provenance.response_ids) ? [...provenance.response_ids] : [],
    },
    verification: {
      status: statusValue(runResponse.status),
      nina: statusValue(runResponse.nina),
      igor: statusValue(igor),
      igor_checks: igor.checks || null,
      replay: statusValue(replay),
      replay_scope: replay.scope || null,
      replay_limitations: replay.not_established || replay.limitations || [],
      policy: statusValue(runResponse.policy),
      human_gate: statusValue(humanGate),
      human_gate_state: statusFields.HUMAN_GATE || humanGate.status || "UNKNOWN",
      execution_allowed: statusFields.EXECUTION_ALLOWED || "UNKNOWN",
      external_actions: runResponse.external_actions || statusFields.EXTERNAL_ACTIONS || "NOT_AUTHORIZED",
    },
    decision_report: decision,
    evidence: validated.ordered.map((record) => ({
      id: record.id,
      tenant_id: record.tenant_id,
      seq: record.seq,
      record_type: record.record_type,
      payload_json: record.payload_json,
      prev_hash: record.prev_hash,
      record_hash: record.record_hash,
    })),
  };
  return bundle;
}

export async function serializeEvidenceBundle(bundle, cryptoProvider = globalThis.crypto) {
  const subtle = requireSubtle(cryptoProvider);
  const canonical = canonicalJson(bundle);
  const digest = hex(await subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
  const envelope = {
    bundle,
    manifest: {
      algorithm: "SHA-256",
      digest,
      canonicalization: "OLA_CANONICAL_JSON_SORTED_KEYS_UTF8_V1",
      authenticity: "UNSIGNED_CHECKSUM_ONLY",
      trust_note: "Unkeyed SHA-256 detects changes relative to this manifest; it is not a digital signature or independent HMAC verification.",
    },
  };
  return JSON.stringify(envelope, null, 2) + "\n";
}

export async function verifyEvidenceBundle(text, cryptoProvider = globalThis.crypto) {
  try {
    const envelope = JSON.parse(text);
    if (!envelope || !envelope.bundle || !envelope.manifest) return { valid: false, reason: "missing bundle or manifest" };
    if (envelope.manifest.algorithm !== "SHA-256") return { valid: false, reason: "unsupported digest algorithm" };
    if (envelope.manifest.canonicalization !== "OLA_CANONICAL_JSON_SORTED_KEYS_UTF8_V1") return { valid: false, reason: "unsupported canonicalization" };
    if (envelope.manifest.authenticity !== "UNSIGNED_CHECKSUM_ONLY") return { valid: false, reason: "unknown authenticity declaration" };
    const subtle = requireSubtle(cryptoProvider);
    const canonical = canonicalJson(envelope.bundle);
    const actual = hex(await subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
    const expected = envelope.manifest.digest;
    if (typeof expected !== "string" || !/^[a-f0-9]{64}$/i.test(expected)) {
      return { valid: false, reason: "invalid manifest digest" };
    }
    return actual === expected
      ? { valid: true, digest: actual }
      : { valid: false, reason: "SHA-256 digest mismatch", actual, expected };
  } catch (error) {
    return { valid: false, reason: error instanceof Error ? error.message : "invalid evidence bundle" };
  }
}

function announce(message) {
  const target = $("#live-status");
  if (target) target.textContent = message;
}

function setPill(selector, value) {
  const target = $(selector);
  if (!target) return;
  const text = statusValue(value);
  target.textContent = text;
  target.className = "pill " + (
    text === "VERIFIED" || text === "READY" ? "verified" :
    ["BLOCK", "FAILED", "DENY", "NOT_AUTHORIZED"].includes(text) ? "blocked" :
    ["REVIEW", "UNKNOWN", "NOT_VERIFIED", "PENDING"].includes(text) ? "review" : "neutral"
  );
}

function appendTimeline(record) {
  const list = $("#evidence-timeline");
  const item = document.createElement("li");
  const seq = document.createElement("b");
  const detail = document.createElement("span");
  seq.textContent = "#" + String(record.seq);
  detail.textContent = record.record_type + " · " + record.id + " · SHA-256 " + record.record_hash.slice(0, 16) + "…";
  item.append(seq, detail);
  list.append(item);
}

function showError(message) {
  const output = $("#task-result");
  if (output) output.textContent = message;
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, { cache: "no-store", credentials: "omit", ...options });
  let body;
  try { body = await response.json(); } catch { body = {}; }
  if (!response.ok) throw new Error(body.detail || ("HTTP " + response.status));
  return body;
}

async function loadRuntime() {
  try {
    const [health, readiness] = await Promise.all([
      fetchJson("/health"),
      fetchJson("/readyz"),
    ]);
    setPill("#runtime-health", health.status === "ok" ? "READY" : "BLOCK");
    $("#core-state").textContent = readiness.core_status || "UNKNOWN";
    $("#acceptance-state").textContent = readiness.system_acceptance || "UNKNOWN";
    $("#source-commit").textContent = readiness.source_commit || "—";
    $("#provider-state").textContent = [readiness.llm_provider, readiness.llm_model].filter(Boolean).join(" / ") || "—";
  } catch {
    setPill("#runtime-health", "UNKNOWN");
    $("#core-state").textContent = "UNKNOWN";
    $("#acceptance-state").textContent = "UNKNOWN";
    announce("Nie udało się potwierdzić stanu runtime.");
  }
}

async function retrieveEvidence(runResponse, apiKey) {
  const ids = runResponse.decision_report?.evidence_ids;
  if (!Array.isArray(ids) || !ids.length) throw new Error("Raport decyzji nie zawiera identyfikatorów dowodów.");
  if (ids.length > 100) throw new Error("Liczba dowodów przekracza limit bezpiecznego eksportu.");
  const records = [];
  for (const id of ids) {
    const record = await fetchJson("/evidence/" + encodeURIComponent(id), {
      headers: { "X-API-Key": apiKey },
    });
    records.push(record);
  }
  return records;
}

function renderRun(runResponse, evidenceRecords) {
  const provenance = runResponse.provenance || {};
  const humanGate = runResponse.human_gate || {};
  const statusFields = runResponse.status_fields || {};
  setPill("#nina-state", runResponse.nina);
  setPill("#igor-state", runResponse.igor);
  setPill("#replay-state", runResponse.replay_verification);
  setPill("#policy-state", runResponse.policy);
  setPill("#human-gate-state", statusFields.HUMAN_GATE || humanGate.status || "REVIEW");
  setPill("#execution-state", statusFields.EXECUTION_ALLOWED || "NOT_AUTHORIZED");
  setPill("#external-state", runResponse.external_actions || "NOT_AUTHORIZED");
  $("#run-id").textContent = runResponse.run_id || "—";
  $("#evidence-count").textContent = String(runResponse.decision_report?.evidence_ids?.length || 0);
  $("#provider-state").textContent = [provenance.provider, provenance.model].filter(Boolean).join(" / ") || "—";
  $("#llm-count").textContent = String(provenance.llm_invocations ?? provenance.response_ids?.length ?? 0);
  $("#replay-scope").textContent = runResponse.replay_verification?.scope || "—";
  $("#verification-details").textContent = JSON.stringify({
    source_commit: provenance.source_commit || provenance.runtime_commit || provenance.commit || runResponse.source_commit || null,
    provider: provenance.provider || null,
    model: provenance.model || null,
    invocation_type: provenance.invocation_type || null,
    response_ids: Array.isArray(provenance.response_ids) ? provenance.response_ids : [],
    igor_checks: runResponse.igor?.checks || null,
    replay_scope: runResponse.replay_verification?.scope || null,
    replay_limitations: runResponse.replay_verification?.not_established || runResponse.replay_verification?.limitations || [],
  }, null, 2);

  const provenanceRecord = evidenceRecords.find((record) => record.record_type === "provenance.runtime");
  let result = "result not returned";
  if (provenanceRecord) {
    try {
      const payload = JSON.parse(provenanceRecord.payload_json);
      if (payload.result !== undefined && payload.result !== null) result = String(payload.result);
    } catch { /* malformed raw evidence is reported by the bundle validator */ }
  }
  $("#task-result").textContent = result;

  const list = $("#evidence-timeline");
  list.replaceChildren();
  for (const record of [...evidenceRecords].sort((a, b) => a.seq - b.seq)) appendTimeline(record);
}

async function runTask(event) {
  event.preventDefault();
  const apiKeyInput = $("#api-key");
  const taskInput = $("#task-input");
  const apiKey = apiKeyInput.value.trim();
  const task = taskInput.value.trim();
  if (!apiKey || !task) {
    if (!apiKey) apiKeyInput.reportValidity();
    if (!task) taskInput.reportValidity();
    return;
  }
  state.runResponse = null;
  state.evidenceRecords = [];
  $("#export-button").disabled = true;
  $("#evidence-integrity").textContent = "NIE SPRAWDZONO";
  $("#evidence-integrity").className = "pill pending";
  $("#run-button").disabled = true;
  $("#task-result").textContent = "Wykonanie w toku…";
  announce("Wysyłam jedno żądanie do NINA. Automatyczne ponowienie jest wyłączone.");

  try {
    const runResponse = await fetchJson("/nina-run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
      body: JSON.stringify({ task, requested_tools: REQUESTED_TOOLS }),
    });
    state.runResponse = runResponse;
    announce("Przebieg NINA zakończony. Pobieram dokładny zestaw rekordów dowodowych.");
    const evidenceRecords = await retrieveEvidence(runResponse, apiKey);
    const bundle = buildEvidenceBundle({ runResponse, evidenceRecords });
    state.evidenceRecords = evidenceRecords;
    renderRun(runResponse, evidenceRecords);
    const check = await verifyEvidenceBundle(
      await serializeEvidenceBundle(bundle)
    );
    if (!check.valid) throw new Error("Weryfikacja manifestu SHA-256 nie powiodła się.");
    $("#evidence-integrity").textContent = "KOMPLETNE · HASH OK";
    $("#evidence-integrity").className = "pill verified";
    $("#export-button").disabled = false;
    announce("Rekordy dowodowe kompletne. Manifest SHA-256 poprawny. Eksport jest dostępny.");
  } catch (error) {
    $("#export-button").disabled = true;
    $("#evidence-integrity").textContent = "BLOKADA EKSPORTU";
    $("#evidence-integrity").className = "pill blocked";
    if (state.runResponse) {
      try { renderRun(state.runResponse, state.evidenceRecords); } catch { /* retain blocked state */ }
    }
    showError(error instanceof Error ? error.message : "Nie udało się zweryfikować dowodów.");
    announce("Eksport zablokowany. Zestaw dowodów nie przeszedł walidacji.");
  } finally {
    apiKeyInput.value = "";
    $("#run-button").disabled = false;
  }
}

async function exportBundle() {
  if (!state.runResponse || !state.evidenceRecords.length) return;
  $("#export-button").disabled = true;
  try {
    const bundle = buildEvidenceBundle({
      runResponse: state.runResponse,
      evidenceRecords: state.evidenceRecords,
    });
    const serialized = await serializeEvidenceBundle(bundle);
    const verification = await verifyEvidenceBundle(serialized);
    if (!verification.valid) throw new Error("Manifest SHA-256 nie przechodzi samoweryfikacji.");
    const blob = new Blob([serialized], { type: "application/json;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = "ola-evidence-" + bundle.run.id + ".json";
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    announce("Pobrano paczkę JSON. SHA-256: " + verification.digest);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Nie udało się utworzyć eksportu.");
    announce("Eksport nie został utworzony.");
  } finally {
    $("#export-button").disabled = false;
  }
}

if (typeof document !== "undefined") {
  $("#demo-task")?.addEventListener("click", () => { $("#task-input").value = DEMO_TASK; });
  $("#run-form")?.addEventListener("submit", runTask);
  $("#export-button")?.addEventListener("click", exportBundle);
  addEventListener("pagehide", () => {
    $("#api-key").value = "";
  });
  loadRuntime();
}