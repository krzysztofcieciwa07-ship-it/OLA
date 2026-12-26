"""Fail-closed release-source contract for all mandatory scan producers."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "${{ github.event.pull_request.head.sha || github.sha }}"


class ReleaseSourceBindingTest(unittest.TestCase):
    def test_security_checkout_uses_exact_source_sha(self):
        for filename in (
            ".github/workflows/codeql.yml",
            ".github/workflows/supply-chain-evidence.yml",
        ):
            with self.subTest(workflow=filename):
                lines = (ROOT / filename).read_text(encoding="utf-8").splitlines()
                count = 0
                for index, line in enumerate(lines):
                    if "uses: actions/checkout@" not in line:
                        continue
                    count += 1
                    block = "\n".join(lines[index + 1:index + 9])
                    self.assertIn("ref: " + SOURCE, block)
                    self.assertIn("persist-credentials: false", block)
                self.assertGreater(count, 0)

    def test_scan_producers_check_actual_git_head(self):
        for filename in (
            ".github/workflows/codeql.yml",
            ".github/workflows/supply-chain-evidence.yml",
        ):
            with self.subTest(workflow=filename):
                content = (ROOT / filename).read_text(encoding="utf-8")
                self.assertIn('EXPECTED_SOURCE_SHA: ' + SOURCE, content)
                self.assertIn('git rev-parse HEAD', content)
                self.assertIn('if [ "$checked_out" != "$EXPECTED_SOURCE_SHA" ]; then', content)
                self.assertIn('exit 1', content)

    def test_final_gate_requires_v4_and_runtime_contract_gates(self):
        content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        start = content.index("required_exact = [")
        end = content.index('with open("required-runs.json"', start)
        required = content[start:end]
        for gate in (
            "Evidence Cryptography V4 Contract",
            "Evidence Cryptography V5 Contract",
            "Python package CI",
            "OLA Local Staging Rehearsal",
        ):
            with self.subTest(gate=gate):
                self.assertIn('"' + gate + '"', required)
        self.assertNotIn('"OLA paid-order PostgreSQL contract"', required)

    def test_revolut_webhook_discovery_stub_matches_production_response_contract(self):
        content = (ROOT / "tests/test_revolut_webhook.py").read_text(encoding="utf-8")
        for field in (
            '"scan_error_codes": []',
            '"refund_candidates": 0',
            '"payment_candidates": 0',
            '"terminal_candidates": 0',
            '"discovered_refunds": 0',
            '"discovered_payments": 0',
            '"discovered_terminal_payments": 0',
        ):
            with self.subTest(field=field):
                self.assertIn(field, content)

    def test_postgres_contract_producer_triggers_match_payment_scope_classifier(self):
        workflow = (ROOT / ".github/workflows/paid-order-postgres.yml").read_text(encoding="utf-8")
        for path_pattern in (
            '      - "app/**"',
            '      - "scripts/**"',
            '      - "tests/**"',
            '      - "migrations/**"',
            '      - "alembic/**"',
            '      - "**/*.sql"',
            '      - "requirements.txt"',
            '      - "requirements-contracts.txt"',
            '      - "pyproject.toml"',
            '      - "poetry.lock"',
            '      - "uv.lock"',
        ):
            with self.subTest(path_pattern=path_pattern):
                self.assertEqual(workflow.count(path_pattern), 2)

    def test_postgres_gate_is_scope_aware_and_fails_closed_for_unknowns(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn("python scripts/release_gate_scope.py changed-files.txt", workflow)
        self.assertIn('if postgres_scope == "REQUIRED":', workflow)
        self.assertIn('"status": "not_applicable"', workflow)
        self.assertIn('run.get("status") not in {"completed", "not_applicable"}', workflow)
        self.assertIn('POSTGRES_GATE_SCOPE="REQUIRED"', workflow)
        self.assertIn("ALL_APPLICABLE_EXACT_SOURCE_EVIDENCE_GATES=SUCCESS", workflow)
        self.assertIn('"status") == "not_applicable"', workflow)
        self.assertIn("changed-files.txt", workflow)
        self.assertIn("postgres-gate-scope.txt", workflow)

    def test_release_gate_verifies_spdx_23_predicate_separately(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        verify = 'gh attestation verify evidence/ola-release-image.tar --repo "$GITHUB_REPOSITORY" --predicate-type "https://spdx.dev/Document/v2.3"'
        self.assertIn(verify, workflow)
        self.assertIn('sbom = statements("sbom-attestation-verification.json")', workflow)
        self.assertIn('spdx = "https://spdx.dev/Document/v2.3"', workflow)
        self.assertIn('require(sbom, spdx, "RELEASE_IMAGE_SPDX_SBOM")', workflow)
        self.assertNotIn('spdx = "https://spdx.dev/Document"', workflow)
        self.assertIn("sbom-attestation-verification.json", workflow)




    def test_12h_evidence_flow_pr_runs_are_scoped_to_the_exact_source_sha(self):
        workflow = (ROOT / ".github/workflows/ola-12h-autoflow.yml").read_text(encoding="utf-8")
        self.assertIn("group: ola-12h-autoflow-${{ github.event.pull_request.number || github.ref }}-${{ github.event.pull_request.head.sha || 'main' }}", workflow)
        self.assertIn("cancel-in-progress: false", workflow)

    def test_final_gate_never_accepts_evidence_from_another_commit(self):
        content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertNotIn("required_reference", content)
        self.assertNotIn("reference-runs.json", content)
        self.assertNotIn("reference_gates", content)
        self.assertNotIn("branch=main&event=push", content)
        self.assertIn('"target_sha": target_sha', content)
        self.assertIn('run.get("head_sha") != target_sha', content)
        self.assertIn("mismatched_source", content)
        self.assertIn("ALL_APPLICABLE_EXACT_SOURCE_EVIDENCE_GATES=SUCCESS", content)

    def test_release_manifest_never_calls_green_ci_production_verified(self):
        content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn('status="ATTESTED_PENDING_HUMAN"', content)
        self.assertNotIn('status="VERIFIED"', content)
        self.assertIn('python -m unittest discover -s tests -p "test_release_source_binding.py"', content)


    def test_runtime_image_source_is_embedded_and_not_environment_asserted(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        nina = (ROOT / ".github/workflows/nina-igor-ollama.yml").read_text(encoding="utf-8")
        release = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        runtime = (ROOT / "app/runtime_provenance.py").read_text(encoding="utf-8")
        self.assertIn("org.opencontainers.image.revision", dockerfile)
        self.assertIn("chown -R root:root /app", dockerfile)
        self.assertIn("chmod -R a-w /app", dockerfile)
        self.assertIn("ola-build-info.json", dockerfile)
        self.assertIn("OLA_REQUIRE_BUILD_INFO=1", dockerfile)
        self.assertIn("--build-arg OLA_SOURCE_COMMIT=", nina)
        self.assertIn("OLA_REQUIRE_BUILD_INFO=1", nina)
        self.assertIn("0000000000000000000000000000000000000000", nina)
        self.assertIn("--build-arg OLA_SOURCE_COMMIT=", release)
        self.assertIn("Assert release image source label", release)
        self.assertIn("OLA_REQUIRE_BUILD_INFO=1", release)
        self.assertIn("/readyz", release)
        self.assertIn("RELEASE_IMAGE_SOURCE_BINDING=VERIFIED", release)
        self.assertIn("build_info_mutable", (ROOT / "app/main.py").read_text(encoding="utf-8"))
        self.assertIn("OLA_RUNTIME_COMMIT is a compatibility fallback", runtime)

    def test_ci_provenance_verifiers_use_canonical_runtime_source_resolver(self):
        parallel = (ROOT / "scripts/verify_nina_parallel_ollama.py").read_text(encoding="utf-8")
        provenance = (ROOT / "scripts/verify_provenance_runtime.py").read_text(encoding="utf-8")
        self.assertIn("from app.runtime_provenance import runtime_source_commit", parallel)
        self.assertIn("commit = runtime_source_commit()", parallel)
        self.assertNotIn('os.environ["OLA_RUNTIME_COMMIT"]', parallel)
        self.assertIn("from app.runtime_provenance import runtime_source_commit", provenance)
        self.assertIn("actual_commit = runtime_source_commit()", provenance)
        self.assertNotIn('os.getenv("OLA_RUNTIME_COMMIT")', provenance)
        self.assertIn("APP_ROOT = Path(__file__).resolve().parents[1]", provenance)
        self.assertIn("sys.path.insert(0, str(APP_ROOT))", provenance)
        self.assertLess(provenance.index("sys.path.insert(0, str(APP_ROOT))"),
                        provenance.index("from app.runtime_provenance import runtime_source_commit"))


    def test_automated_runtime_never_claims_human_approval(self):
        proof = (ROOT / ".github/workflows/nina-real-runtime-provenance.yml").read_text(encoding="utf-8")
        igor = (ROOT / ".github/workflows/igor-independent-evidence.yml").read_text(encoding="utf-8")
        self.assertIn('"human_gate":"PENDING"', proof)
        self.assertNotIn('"human_gate":"VERIFIED"', proof)
        self.assertIn('assert d["human_gate"]=="PENDING"', proof)
        self.assertIn("from app.igor_evidence_verifier import verify_chain", proof)
        self.assertIn("chain_ok,chain_reason=verify_chain(records); assert chain_ok,chain_reason", proof)
        verifier = (ROOT / "app/igor_evidence_verifier.py").read_text(encoding="utf-8")
        self.assertIn("def verify_chain(records, environ=None):", verifier)
        self.assertIn("hmac.compare_digest(expected, supplied)", verifier)
        self.assertIn('return False, "record hash mismatch"', verifier)
        self.assertNotIn("assert record_hash==api_key_fingerprint(", proof)
        self.assertIn('assert d["human_gate"]=="PENDING"', igor)


    def test_runtime_workflows_pin_exact_source_and_image_revision(self):
        contracts = {
            ".github/workflows/e2e.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/ola-product-gate.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/provenance-gate-final.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/provenance-mutation.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/runtime-stress.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/state-continuity.yml": "ref: ${{ env.OLA_SOURCE_SHA }}",
            ".github/workflows/nina-real-runtime-provenance.yml": "ref: ${{ env.EXPECTED_COMMIT }}",
            ".github/workflows/ollama-real-runtime.yml": "ref: ${{ github.event.pull_request.head.sha || github.sha }}",
            ".github/workflows/igor-independent-evidence.yml": "ref: ${{ env.SOURCE_COMMIT }}",
            ".github/workflows/nina-igor-ollama.yml": "ref: ${{ github.event.pull_request.head.sha || github.sha }}",
        }
        for filename, checkout_ref in contracts.items():
            with self.subTest(workflow=filename):
                content = (ROOT / filename).read_text(encoding="utf-8")
                self.assertIn(checkout_ref, content)
                self.assertIn("--build-arg OLA_SOURCE_COMMIT=", content)
                self.assertIn("org.opencontainers.image.revision", content)
                self.assertIn("OLA_RUNTIME_COMMIT", content)

    def test_independent_igor_uses_the_same_legacy_pepper_source_as_nina(self):
        nina = (ROOT / ".github/workflows/nina-real-runtime-provenance.yml").read_text(encoding="utf-8")
        igor = (ROOT / ".github/workflows/igor-independent-evidence.yml").read_text(encoding="utf-8")
        self.assertIn("OLA_API_KEY_PEPPER: ${{ github.event.pull_request.head.sha || github.sha }}", nina)
        self.assertIn("SOURCE_COMMIT: ${{ inputs.source_commit }}", igor)
        self.assertIn("OLA_API_KEY_PEPPER: ${{ inputs.source_commit }}", igor)
        self.assertNotIn("OLA_API_KEY_PEPPER: ${{ github.sha }}", igor)
        ollama_igor = (ROOT / ".github/workflows/igor-independent-ollama-evidence.yml").read_text(encoding="utf-8")
        self.assertIn("OLA_API_KEY_PEPPER: ${{ inputs.source_commit }}", ollama_igor)
        self.assertIn("ref: ${{ inputs.source_commit }}", ollama_igor)

    def test_nina_ollama_exports_runtime_image_revision_for_igor(self):
        workflow = (ROOT / ".github/workflows/nina-igor-ollama.yml").read_text(encoding="utf-8")
        self.assertIn("EXPECTED_SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", workflow)
        self.assertIn("docker image inspect --format", workflow)
        self.assertIn('test "$(cat runtime-image-revision.txt)" = "$EXPECTED_SOURCE_SHA"', workflow)
        self.assertIn('OLA_BUILD_EXPECTED_SHA="$EXPECTED_SOURCE_SHA"', workflow)
        self.assertIn("source_commit: ${{ github.event.pull_request.head.sha || github.sha }}", workflow)
    def test_pull_request_manifest_never_claims_attestation(self):
        content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.final-production.result == 'success'", content)
        self.assertIn('source_attestation="NOT_PERFORMED"', content)
        self.assertIn('image_attestation="NOT_PERFORMED"', content)
        self.assertIn('status="PREMERGE_CI_PASSED"', content)


    def test_trivy_manifest_metadata_is_newline_separated_and_complete(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn("verification_lines = [", workflow)
        self.assertIn(r'"\n".join(verification_lines) + "\n"', workflow)
        self.assertIn('[ "$trivy_report_artifact" != "ola-release-image.tar" ]', workflow)
        self.assertIn(r'[[ "$trivy_report_sha256" =~ ^[0-9a-f]{64}$ ]]', workflow)


    def test_python_image_backports_and_checks_both_expat_fixes(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        backport = (ROOT / "scripts/apply_expat_valueless_default_patch.py").read_text(encoding="utf-8")
        self.assertIn("apply_expat_cve_patch.py Modules/expat/xmlparse.c", dockerfile)
        self.assertIn("apply_expat_valueless_default_patch.py Modules/expat/xmlparse.c", dockerfile)
        self.assertIn("verify_expat_duplicate_attlist.py", dockerfile)
        self.assertIn("verify_expat_valueless_default_attlist.py", dockerfile)
        self.assertIn("CVE-2026-141595", backport)
        self.assertIn("d6febd894fd9e1df62af203d16bd478f7e7e50b4", backport)
        self.assertIn("gnupg", dockerfile)
        self.assertIn("PYTHON_GPG_FINGERPRINT=7169605F62C751356D054A26A821E680E5FA6305", dockerfile)
        self.assertIn("gpg --batch --verify /tmp/python.tar.xz.asc /tmp/python.tar.xz", dockerfile)
        self.assertIn("actual_fingerprint", dockerfile)


    def test_runtime_image_copies_only_runtime_scripts(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        runtime_section = dockerfile.split("WORKDIR /app", 1)[1]
        self.assertNotIn("COPY scripts ./scripts", runtime_section)
        copy_block = dockerfile.split("COPY scripts/apply_main_ruleset.py", 1)[1].split("COPY web", 1)[0]
        continuation_lines = copy_block.splitlines()[:-1]
        for line in continuation_lines:
            self.assertTrue(line.endswith("\\"))
            self.assertFalse(line.endswith("\\\\"))
        for build_only in (
            "apply_expat_cve_patch.py",
            "apply_expat_valueless_default_patch.py",
            "verify_expat_duplicate_attlist.py",
            "verify_expat_valueless_default_attlist.py",
        ):
            with self.subTest(script=build_only):
                self.assertNotIn("scripts/" + build_only, runtime_section)
        self.assertIn("scripts/run_paid_order_worker.py", copy_block)


    def test_expat_valueless_default_verifier_covers_semantics_and_dtd_copy(self):
        verifier = (ROOT / "scripts/verify_expat_valueless_default_attlist.py").read_text(encoding="utf-8")
        for contract in (
            "verify_implied_attribute_unspecified",
            "verify_implied_attribute_specified_and_normalized",
            "verify_duplicate_explicit_implied_attribute_rejected",
            "verify_interleaved_value_defaults",
            "verify_dtd_copy_preserves_default_index",
            "ExternalEntityParserCreate",
            "XML_ERROR_DUPLICATE_ATTRIBUTE",
        ):
            with self.subTest(contract=contract):
                self.assertIn(contract, verifier)

    def test_production_manifest_labels_docker_image_id_accurately(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        docs = (ROOT / "docs/security/OLA_CONTAINER_BASELINE_CANDIDATE.md").read_text(encoding="utf-8")
        self.assertIn("release-image-id.txt", workflow)
        self.assertIn("release_image_id", workflow)
        self.assertIn("release_image_id_semantics", workflow)
        self.assertIn("docker-engine-version.txt", workflow)
        self.assertIn("docker-image-store.json", workflow)
        self.assertIn("docker version --format", workflow)
        self.assertIn("docker info --format '{{json .DriverStatus}}'", workflow)
        self.assertIn("docker_engine_version", workflow)
        self.assertIn("docker_image_store", workflow)
        self.assertNotIn("release_image_index_digest", workflow)
        self.assertNotIn("release-image-index-digest.txt", workflow)
        self.assertIn("Docker Engine `ImageInspect.Id`", docs)
        self.assertIn("containerd image store", docs)
        self.assertIn("target descriptor", docs)
        self.assertIn("archive config digest", docs)
        self.assertIn("Do not assume it equals the archive config digest", docs)


    def test_supply_chain_image_and_attestation_boundary(self):
        supply = (ROOT / ".github/workflows/supply-chain-evidence.yml").read_text(encoding="utf-8")
        build = supply.split("      - name: Build immutable local image", 1)[1].split(
            "      - name: Trivy filesystem and config report", 1
        )[0]
        self.assertIn('--build-arg "OLA_SOURCE_COMMIT=', build)
        self.assertIn("org.opencontainers.image.revision", build)
        self.assertIn("SUPPLY_CHAIN_IMAGE_SOURCE_LABEL=VERIFIED", build)
        self.assertIn("SUPPLY_CHAIN_IMAGE_BUILD_INFO=VERIFIED", build)
        self.assertIn("version: v0.77.0", supply)
        self.assertIn('ignore-unfixed: false\n          skip-setup-trivy: true', supply)
        self.assertIn('SUPPLY_CHAIN_ATTESTATIONS=NOT_PERFORMED', supply)
        self.assertIn(".github/workflows/final-production-gate.yml", supply)
        self.assertNotIn("actions/attest-build-provenance@", supply)
        self.assertNotIn("actions/attest@", supply)
        security_image_job = supply.split("  security-image:", 1)[1]
        self.assertNotIn("attestations: write", security_image_job)
        self.assertNotIn("id-token: write", security_image_job)
        self.assertIn('json.dumps(record, sort_keys=True) + "\\n"', supply)


    def test_attestation_write_permissions_are_confined_to_main_only_job(self):
        content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        producer = content.split("  final-production:", 1)[1].split("  release-attestation:", 1)[0]
        attestation = content.split("  release-attestation:", 1)[1].split("  finalize-production-evidence:", 1)[0]
        manifest = content.split("  finalize-production-evidence:", 1)[1]
        self.assertNotIn("id-token: write", producer)
        self.assertNotIn("attestations: write", producer)
        self.assertIn("id-token: write", attestation)
        self.assertIn("attestations: write", attestation)
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.final-production.result == 'success'", attestation)
        self.assertNotIn("id-token: write", manifest)
        self.assertNotIn("attestations: write", manifest)
        self.assertIn("actions/download-artifact@", attestation)
        self.assertIn("release-attestation-summary.json", manifest)
        self.assertIn('"human_gate": "${human_gate}"', manifest)
        self.assertNotIn("${status ==", manifest)


    def test_staging_rehearsal_runs_on_main_push_with_exact_source_sha(self):
        workflow = (ROOT / ".github/workflows/staging-rehearsal.yml").read_text(encoding="utf-8")
        trigger_lines = workflow.split("permissions:", 1)[0].splitlines()
        push_index = trigger_lines.index("  push:")
        self.assertEqual(
            trigger_lines[push_index + 1:push_index + 3],
            ["    branches:", "      - main"],
        )
        self.assertIn("  pull_request:", trigger_lines)
        self.assertIn("  workflow_dispatch:", trigger_lines)
        self.assertLess(push_index, trigger_lines.index("  pull_request:"))
        self.assertIn("ref: " + SOURCE, workflow)
        self.assertIn("OLA_RUNTIME_COMMIT: " + SOURCE, workflow)
        trigger_end = workflow.index("permissions:")
        triggers = workflow[:trigger_end]
        self.assertNotIn("paths:", triggers)


if __name__ == "__main__":
    unittest.main()

    @staticmethod
    def _evaluate_github_workflow_condition(expression, values):
        """Evaluate the small, side-effect-free expression subset used by these gates."""
        expression = expression.strip()
        if expression.startswith("${{") and expression.endswith("}}"):
            expression = expression[3:-2].strip()
        for token, value in sorted(values.items(), key=lambda item: len(item[0]), reverse=True):
            expression = expression.replace(token, repr(value))
        expression = expression.replace("&&", " and ").replace("||", " or ")
        tree = ast.parse(expression, mode="eval")

        def visit(node):
            if isinstance(node, ast.Expression):
                return visit(node.body)
            if isinstance(node, ast.Constant):
                return node.value
            if isinstance(node, ast.BoolOp):
                if isinstance(node.op, ast.And):
                    for item in node.values:
                        if not visit(item):
                            return False
                    return True
                if isinstance(node.op, ast.Or):
                    for item in node.values:
                        if visit(item):
                            return True
                    return False
            if isinstance(node, ast.Compare):
                left = visit(node.left)
                result = True
                for operator, comparator in zip(node.ops, node.comparators):
                    right = visit(comparator)
                    if isinstance(operator, ast.Eq):
                        result = result and left == right
                    elif isinstance(operator, ast.NotEq):
                        result = result and left != right
                    else:
                        raise AssertionError(f"Unsupported workflow operator: {type(operator).__name__}")
                    left = right
                return result
            raise AssertionError(f"Unsupported workflow expression: {type(node).__name__}")

        return bool(visit(tree))

    def test_optional_openai_credential_check_runs_only_when_key_is_configured(self):
        workflows = (
            ".github/workflows/e2e.yml",
            ".github/workflows/nina-real-runtime-provenance.yml",
            ".github/workflows/ola-product-gate.yml",
        )
        cases = (
            (False, "push", "owner/OLA", "owner/OLA", False),
            (False, "pull_request", "owner/OLA", "owner/OLA", False),
            (True, "push", "owner/OLA", "owner/OLA", True),
            (True, "pull_request", "owner/OLA", "owner/OLA", True),
            (True, "pull_request", "fork/OLA", "owner/OLA", False),
        )
        step_marker = "- name: Require and validate OpenAI credential for first-party runtime gate"
        for filename in workflows:
            with self.subTest(workflow=filename):
                lines = (ROOT / filename).read_text(encoding="utf-8").splitlines()
                step_indexes = [index for index, line in enumerate(lines) if line.strip() == step_marker]
                self.assertEqual(len(step_indexes), 1)
                if len(step_indexes) != 1:
                    continue
                condition_line = next(
                    (line.strip() for line in lines[step_indexes[0] + 1:step_indexes[0] + 6]
                     if line.strip().startswith("if:")),
                    None,
                )
                self.assertIsNotNone(condition_line)
                if condition_line is None:
                    continue
                expression = condition_line.split(":", 1)[1].strip()
                for available, event, head_repo, repository, expected in cases:
                    values = {
                        "env.OPENAI_AVAILABLE": "true" if available else "false",
                        "github.event_name": event,
                        "github.event.pull_request.head.repo.full_name": head_repo,
                        "github.repository": repository,
                    }
                    with self.subTest(
                        available=available, event=event, head_repo=head_repo,
                        repository=repository, expected=expected,
                    ):
                        self.assertEqual(
                            self._evaluate_github_workflow_condition(expression, values),
                            expected,
                        )

