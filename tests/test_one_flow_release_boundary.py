import copy
import unittest

from scripts.check_one_flow_release_boundary import validate

SHA = "a" * 40


def proof():
    return {
        "commit": SHA,
        "flow": ["NINA", "REAL_OLLAMA_LLM", "IGOR", "PROVENANCE", "REPLAY", "HUMAN_GATE"],
        "nina_status": "VERIFIED",
        "igor_status": "VERIFIED",
        "provenance_status": "VERIFIED",
        "replay_status": "VERIFIED",
        "policy_status": "VERIFIED",
        "provider": "ollama",
        "llm_invocations": 6,
        "run_id": "run-test",
        "tenant_id": "tenant-test",
        "human_gate_status": "BLOCK",
        "status": "REVIEW",
        "status_fields": {"HUMAN_GATE": "REVIEW", "EXECUTION_ALLOWED": "REVIEW"},
    }


class SingleFlowReleaseBoundaryTests(unittest.TestCase):
    def test_valid_technical_flow_is_not_production_approval(self):
        self.assertEqual(validate(proof(), SHA), [])

    def test_wrong_source_rejected(self):
        self.assertIn("source SHA mismatch", validate(proof(), "b" * 40))

    def test_missing_independent_verification_rejected(self):
        item = proof()
        item["igor_status"] = "PENDING"
        self.assertTrue(validate(item, SHA))

    def test_false_human_approval_rejected(self):
        item = proof()
        item["human_gate_status"] = "APPROVED"
        item["status"] = "VERIFIED"
        self.assertIn("unsafe production authorization claim", validate(item, SHA))

    def test_wrong_authorization_fields_rejected(self):
        item = proof()
        item["status_fields"]["EXECUTION_ALLOWED"] = "PASS"
        self.assertIn("human authorization boundary mismatch", validate(item, SHA))

    def test_missing_or_malformed_proof_rejected(self):
        self.assertTrue(validate(None, SHA))
        self.assertTrue(validate({"status_fields": []}, SHA))
        self.assertTrue(validate(proof(), "invalid"))

    def test_wrong_flow_and_invocations_rejected(self):
        item = copy.deepcopy(proof())
        item["flow"].remove("IGOR")
        item["llm_invocations"] = 0
        self.assertTrue(validate(item, SHA))


if __name__ == "__main__":
    unittest.main()
