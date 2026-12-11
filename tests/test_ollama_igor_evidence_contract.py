"""Contract tests for independently verifying and bundling real Ollama evidence."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OllamaIndependentEvidenceContractTest(unittest.TestCase):
    def test_ollama_producer_exports_verifiable_tenant_database(self):
        workflow = (ROOT / ".github/workflows/nina-igor-ollama.yml").read_text(encoding="utf-8")
        self.assertIn("nina-ollama-evidence.sqlite3", workflow)
        self.assertIn("evidence_records", workflow)
        self.assertIn("nina-igor-ollama-full-flow-", workflow)
        self.assertIn("igor-independent-ollama-evidence.yml", workflow)
        # This fixture asserts six actual Ollama responses, so it must grant
        # llm_agent explicitly rather than testing the safe-expression-only path.
        self.assertIn('"requested_tools":["safe_expression","llm_agent"]', workflow)

    def test_real_openai_workflows_use_explicit_nina_llm_capability(self):
        for workflow_name in (
            "e2e.yml",
            "nina-real-runtime-provenance.yml",
            "ola-product-gate.yml",
        ):
            workflow = (ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8")
            with self.subTest(workflow=workflow_name):
                self.assertIn("/nina-run", workflow)
                self.assertIn('"requested_tools":["safe_expression","llm_agent"]', workflow)

    def test_public_agent_run_is_kept_out_of_real_llm_test_path(self):
        workflow = (ROOT / ".github/workflows/ola-product-gate.yml").read_text(encoding="utf-8")
        self.assertIn("Assert public agent endpoint remains LLM-restricted", workflow)
        self.assertIn('item["invocation_type"]=="local_deterministic_model"', workflow)


    def test_independent_gate_recomputes_real_ollama_evidence(self):
        workflow = (ROOT / ".github/workflows/igor-independent-ollama-evidence.yml").read_text(encoding="utf-8")
        for required in (
            "scripts/verify_agent_runtime.py",
            "--expected-provider",
            "ollama",
            "--expected-invocation-type",
            "real_llm",
            "--db-path",
            "nina-ollama-evidence.sqlite3",
            "TAMPER_MUTATION=BLOCK",
            "DEFERRED_TO_TRUSTED_MAIN_AUTOFLOW",
            "HUMAN_GATE=PENDING",
        ):
            with self.subTest(required=required):
                self.assertIn(required, workflow)

    def test_fork_pr_verifier_does_not_request_release_attestation_permissions(self):
        workflow = (ROOT / ".github/workflows/igor-independent-ollama-evidence.yml").read_text(encoding="utf-8")
        self.assertNotIn("id-token: write", workflow)
        self.assertNotIn("attestations: write", workflow)
        self.assertNotIn("uses: actions/attest@", workflow)
        self.assertNotIn("gh attestation verify", workflow)
        self.assertIn("DEFERRED_TO_TRUSTED_MAIN_AUTOFLOW", workflow)

    def test_human_gate_is_never_auto_approved(self):
        workflow = (ROOT / ".github/workflows/igor-independent-ollama-evidence.yml").read_text(encoding="utf-8")
        self.assertIn('"human_gate":"PENDING"', workflow)
        self.assertNotIn('"human_gate":"VERIFIED"', workflow)

    def test_final_production_requires_nested_independent_igor_job(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn("OLA 12h Autonomous Evidence Flow", workflow)
        self.assertIn('autoflow_run = exact.get("OLA 12h Autonomous Evidence Flow")', workflow)
        self.assertIn("real_ollama_flow / nina-igor-ollama-full-flow", workflow)
        self.assertIn("real_ollama_flow / igor-independent-ollama / igor-ollama", workflow)
        self.assertIn("IGOR Independent Ollama Evidence Gate", workflow)
        self.assertIn("OLA 12h Evidence Aggregator", workflow)
        self.assertIn("jobs_by_name", workflow)


if __name__ == "__main__":
    unittest.main()
