#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { createHash, webcrypto } from "node:crypto";
import {
  buildEvidenceBundle,
  serializeEvidenceBundle,
  verifyEvidenceBundle,
} from "../web/evidence-control-room.mjs";

async function main() {
  const receiptPath = process.argv[2];
  const outputDir = process.argv[3] ? resolve(process.argv[3]) : process.cwd();
  if (!receiptPath) {
    throw new Error("Usage: node scripts/export_evidence_bundle.mjs <PASS-receipt.json> [output-dir]");
  }

  const receipt = JSON.parse(await readFile(resolve(receiptPath), "utf8"));
  if (receipt.status !== "PASS") throw new Error("Only PASS receipts can be exported");
  if (!receipt.ui_run_response || !Array.isArray(receipt.evidence_records)) {
    throw new Error("Receipt does not contain the allowlisted UI response and exact evidence records");
  }

  const bundle = buildEvidenceBundle({
    runResponse: receipt.ui_run_response,
    evidenceRecords: receipt.evidence_records,
  });
  const serialized = await serializeEvidenceBundle(bundle, webcrypto);
  const positive = await verifyEvidenceBundle(serialized, webcrypto);
  if (!positive.valid) throw new Error("Unchanged export did not verify");

  const envelope = JSON.parse(serialized);
  envelope.bundle.evidence[0].payload_json += " ";
  const negative = await verifyEvidenceBundle(JSON.stringify(envelope), webcrypto);
  if (negative.valid) throw new Error("Tampered evidence bundle was not rejected");

  const fileName = "ola-evidence-" + bundle.run.id + ".json";
  const outputPath = join(outputDir, fileName);
  await writeFile(outputPath, serialized, { encoding: "utf8", flag: "wx" });

  const byteHash = createHash("sha256").update(Buffer.from(serialized, "utf8")).digest("hex");
  const report = {
    schema: "ola.evidence-bundle-export-report/v1",
    status: "PASS",
    run_id: bundle.run.id,
    tenant_id: bundle.run.tenant_id,
    source_commit: bundle.run.source_commit,
    provider: bundle.run.provider,
    model: bundle.run.model,
    llm_invocations: bundle.run.llm_invocations,
    evidence_count: bundle.evidence.length,
    manifest_digest: positive.digest,
    downloaded_file_sha256: byteHash,
    unchanged_bundle: "VERIFIED",
    tampered_bundle: "REJECTED",
    manifest_authenticity: envelope.manifest.authenticity,
    signature_note: envelope.manifest.trust_note,
    bundle_file: basename(outputPath),
    source_receipt: basename(resolve(receiptPath)),
  };
  const reportPath = outputPath.replace(/\.json$/i, ".verification.json");
  await writeFile(reportPath, JSON.stringify(report, null, 2) + "\n", { encoding: "utf8", flag: "wx" });
  process.stdout.write(JSON.stringify({
    status: report.status,
    run_id: report.run_id,
    evidence_count: report.evidence_count,
    manifest_digest: report.manifest_digest,
    downloaded_file_sha256: report.downloaded_file_sha256,
    unchanged_bundle: report.unchanged_bundle,
    tampered_bundle: report.tampered_bundle,
    bundle_file: outputPath,
    verification_report: reportPath,
  }) + "\n");
}

main().catch((error) => {
  process.stderr.write((error instanceof Error ? error.message : "Export failed") + "\n");
  process.exitCode = 1;
});