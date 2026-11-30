import unittest
from scripts.verify_supply_chain_attestation import verify_attestation_data
SLSA="https://<scrubbed-url-domain>/provenance/v1"
def make_attestation(source,subject,*,repo="krzysztofcieciwa07-ship-it/OLA",path=".github/workflows/supply-chain-evidence.yml",ref="refs/heads/main",trigger="push",subjects=None):
    uri=f"https://<scrubbed-url-domain>/%7Brepo}"; signer=f"{uri}/{path}@{ref}"
    return [{"verificationResult":{"signature":{"certificate":{"sourceRepositoryDigest":source,"sourceRepositoryURI":uri,"sourceRepositoryRef":ref,"githubWorkflowSHA":source,"githubWorkflowRepository":repo,"githubWorkflowRef":ref,"githubWorkflowTrigger":trigger,"githubWorkflowName":"OLA Supply Chain Evidence Gate","buildSignerURI":signer,"buildConfigURI":signer}},"verifiedIdentity":{"subjectAlternativeName":signer},"verifiedTimestamps":[{"type":"Tlog"}],"statement":{"_type":"https://<scrubbed-url-domain>/Statement/v1","predicateType":SLSA,"subject":subjects if subjects is not None else [{"name":"ola-image.tar","digest":{"sha256":subject}}],"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"path":path,"ref":ref,"repository":uri}},"resolvedDependencies":[{"digest":{"gitCommit":source}}]}}}}}]
class AttestationTests(unittest.TestCase):
    def setUp(self):
        self.s="a"*40; self.d="b"*64; self.kw=dict(expected_source_sha=self.s,expected_repository="krzysztofcieciwa07-ship-it/OLA",expected_workflow_path=".github/workflows/supply-chain-evidence.yml",expected_workflow_ref="refs/heads/main",expected_subject_sha256=self.d)
    def ok(self,data): return verify_attestation_data(data,**self.kw)
    def denied(self,data):
        with self.assertRaises(ValueError): self.ok(data)
    def test_exact(self): self.assertEqual(self.ok(make_attestation(self.s,self.d))["status"],"VERIFIED")
    def test_wrong_source(self): self.denied(make_attestation("c"*40,self.d))
    def test_wrong_digest(self): self.denied(make_attestation(self.s,"d"*64))
    def test_wrong_repo(self): self.denied(make_attestation(self.s,self.d,repo="other/repo"))
    def test_wrong_path(self): self.denied(make_attestation(self.s,self.d,path=".github/workflows/attacker.yml"))
    def test_non_main(self): self.denied(make_attestation(self.s,self.d,ref="refs/heads/release"))
    def test_pr_trigger(self): self.denied(make_attestation(self.s,self.d,trigger="pull_request"))
    def test_schedule_trigger(self): self.denied(make_attestation(self.s,self.d,trigger="schedule"))
    def test_dispatch_trigger(self): self.denied(make_attestation(self.s,self.d,trigger="workflow_dispatch"))
    def test_missing_identity(self):
        d=make_attestation(self.s,self.d); d[0]["verificationResult"]["verifiedIdentity"]={}; self.denied(d)
    def test_ambiguous_subjects(self):
        subjects=[{"name":"a","digest":{"sha256":self.d}},{"name":"b","digest":{"sha256":self.d}}]; self.denied(make_attestation(self.s,self.d,subjects=subjects))
if __name__=="__main__": unittest.main()
