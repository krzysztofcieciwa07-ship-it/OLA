import unittest
from scripts.check_production_gate_contract import GATES, validate

SHA = "a" * 40


def record(gate, status="BLOCKED"):
    return {
        "gate_id": gate,
        "candidate_sha": SHA,
        "environment": "staging",
        "owner": "operator",
        "reviewer": "independent-reviewer",
        "status": status,
        "evidence_refs": [],
        "evidence_hashes": [],
        "tested_at": "",
        "expires_at": "",
        "exceptions": [],
        "approval_ref": "",
    }


class ProductionGateContractTests(unittest.TestCase):
    def test_complete_blocked_manifest_is_structurally_valid(self):
        self.assertEqual(validate({"gates": [record(g) for g in GATES]}, SHA), [])

    def test_missing_gate_fails(self):
        self.assertTrue(any("missing gates" in e for e in validate({"gates": [record(g) for g in GATES[:-1]]}, SHA)))

    def test_duplicate_gate_fails(self):
        rows = [record(g) for g in GATES] + [record(GATES[0])]
        self.assertTrue(any("duplicate" in e for e in validate({"gates": rows}, SHA)))

    def test_wrong_sha_fails(self):
        rows = [record(g) for g in GATES]
        rows[0]["candidate_sha"] = "b" * 40
        self.assertTrue(any("wrong source SHA" in e for e in validate({"gates": rows}, SHA)))

    def test_pass_without_evidence_fails(self):
        rows = [record(g) for g in GATES]
        rows[0]["status"] = "PASS"
        self.assertTrue(any("PASS missing" in e for e in validate({"gates": rows}, SHA)))

    def test_not_applicable_without_reason_fails(self):
        rows = [record(g) for g in GATES]
        rows[0]["status"] = "NOT_APPLICABLE"
        self.assertTrue(any("NOT_APPLICABLE requires" in e for e in validate({"gates": rows}, SHA)))

    def test_list_status_fails_closed_without_exception(self):
        rows = [record(g) for g in GATES]
        rows[0]["status"] = ["PASS"]
        self.assertTrue(any("invalid status" in e for e in validate({"gates": rows}, SHA)))

    def test_pass_with_malformed_evidence_fails(self):
        rows = [record(g) for g in GATES]
        rows[0].update(status="PASS", tested_at="2026-01-01", expires_at="2026-02-01", approval_ref="approval", evidence_refs=[None], evidence_hashes=[" "])
        self.assertTrue(any("malformed evidence" in e for e in validate({"gates": rows}, SHA)))

    def test_not_applicable_blank_justification_fails(self):
        rows = [record(g) for g in GATES]
        rows[0].update(status="NOT_APPLICABLE", exceptions=[" "])
        self.assertTrue(any("requires justification" in e for e in validate({"gates": rows}, SHA)))


if __name__ == "__main__":
    unittest.main()
