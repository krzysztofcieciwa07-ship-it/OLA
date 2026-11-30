#!/usr/bin/env python3
"""Fail-closed verifier for source-bound SLSA provenance attestations."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
from typing import Any
_SHA1=re.compile(r"^[0-9a-f]{40}$")
_SHA256=re.compile(r"^[0-9a-f]{64}$")
_SLSA="https://<scrubbed-url-domain>/provenance/v1"
_STATEMENT="https://<scrubbed-url-domain>/Statement/v1"
_WORKFLOW="OLA Supply Chain Evidence Gate"
def _workflow_path(v:str)->bool:
    return isinstance(v,str) and v.startswith(".github/workflows/") and "\\" not in v and all(p not in {"",".",".."} for p in v.split("/")) and v.endswith((".yml",".yaml"))
def verify_attestation_data(data:Any,*,expected_source_sha:str,expected_repository:str,expected_workflow_path:str,expected_workflow_ref:str,expected_subject_sha256:str,expected_workflow_name:str=_WORKFLOW)->dict[str,str]:
    if not isinstance(expected_source_sha,str) or not _SHA1.fullmatch(expected_source_sha): raise ValueError("invalid expected source SHA")
    if not isinstance(expected_subject_sha256,str) or not _SHA256.fullmatch(expected_subject_sha256): raise ValueError("invalid expected subject SHA-256")
    if not isinstance(expected_repository,str) or not expected_repository.strip(): raise ValueError("expected repository required")
    if not _workflow_path(expected_workflow_path): raise ValueError("invalid expected workflow path")
    if expected_workflow_ref!="refs/heads/main": raise ValueError("attestation restricted to main")
    if not isinstance(data,list): raise ValueError("verification result must be list")
    repo_uri=f"https://<scrubbed-url-domain>/%7Bexpected_repository}"
    signer=f"{repo_uri}/{expected_workflow_path}@{expected_workflow_ref}"
    for item in data:
        vr=item.get("verificationResult") if isinstance(item,dict) else None
        if not isinstance(vr,dict): continue
        ident,times,sig,stmt=vr.get("verifiedIdentity"),vr.get("verifiedTimestamps"),vr.get("signature"),vr.get("statement")
        cert=sig.get("certificate") if isinstance(sig,dict) else None
        if not isinstance(ident,dict) or not ident or not isinstance(times,list) or not times or not isinstance(cert,dict) or not isinstance(stmt,dict): continue
        checks=(cert.get("sourceRepositoryDigest")==expected_source_sha,cert.get("sourceRepositoryURI")==repo_uri,cert.get("sourceRepositoryRef")==expected_workflow_ref,cert.get("githubWorkflowSHA")==expected_source_sha,cert.get("githubWorkflowRepository")==expected_repository,cert.get("githubWorkflowRef")==expected_workflow_ref,cert.get("githubWorkflowTrigger")=="push",cert.get("githubWorkflowName")==expected_workflow_name,cert.get("buildSignerURI")==signer,cert.get("buildConfigURI")==signer,stmt.get("_type")==_STATEMENT,stmt.get("predicateType")==_SLSA)
        if not all(checks): continue
        subjects=stmt.get("subject")
        if not isinstance(subjects,list): continue
        matches=[s for s in subjects if isinstance(s,dict) and isinstance(s.get("digest"),dict) and s["digest"].get("sha256")==expected_subject_sha256]
        if len(matches)!=1 or len(subjects)!=1: continue
        pred=stmt.get("predicate"); bd=pred.get("buildDefinition") if isinstance(pred,dict) else None; ext=bd.get("externalParameters") if isinstance(bd,dict) else None; wf=ext.get("workflow") if isinstance(ext,dict) else None
        if not isinstance(wf,dict) or wf.get("path")!=expected_workflow_path or wf.get("ref")!=expected_workflow_ref or wf.get("repository")!=repo_uri: continue
        deps=bd.get("resolvedDependencies") if isinstance(bd,dict) else None
        if not isinstance(deps,list) or not any(isinstance(d,dict) and isinstance(d.get("digest"),dict) and d["digest"].get("gitCommit")==expected_source_sha for d in deps): continue
        return {"status":"VERIFIED","source_sha":expected_source_sha,"subject_sha256":expected_subject_sha256,"workflow_name":expected_workflow_name,"workflow_path":expected_workflow_path,"workflow_ref":expected_workflow_ref,"trigger":"push","predicate_type":_SLSA}
    raise ValueError("no verified SLSA attestation binds exact main source and subject")
def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("--attestation",required=True); p.add_argument("--subject",required=True); p.add_argument("--expected-source-sha",required=True); p.add_argument("--expected-repository",required=True); p.add_argument("--expected-workflow-path",required=True); p.add_argument("--expected-workflow-ref",required=True); a=p.parse_args(argv)
    try:
        data=json.loads(Path(a.attestation).read_text(encoding="utf-8")); digest=hashlib.sha256(Path(a.subject).read_bytes()).hexdigest(); result=verify_attestation_data(data,expected_source_sha=a.expected_source_sha,expected_repository=a.expected_repository,expected_workflow_path=a.expected_workflow_path,expected_workflow_ref=a.expected_workflow_ref,expected_subject_sha256=digest)
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"SUPPLY_CHAIN_ATTESTATION=FAIL reason={exc}",file=sys.stderr); return 1
    print(json.dumps(result,sort_keys=True)); return 0
if __name__=="__main__": raise SystemExit(main())
