from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "deploy" / "evidence-control-room" / "compose.yaml"
NGINX = ROOT / "deploy" / "evidence-control-room" / "nginx.conf"
PREPARE = ROOT / "scripts" / "prepare_evidence_control_room.ps1"
SMOKE = ROOT / "scripts" / "evidence_control_room_smoke.py"
EXPORT = ROOT / "scripts" / "export_evidence_bundle.mjs"
EGRESS_SCRIPT = ROOT / "scripts" / "check_ecr_egress.py"


class EvidenceControlRoomRuntimeContractTests(unittest.TestCase):
    def test_isolated_compose_uses_internal_app_network_and_route_guarded_publisher(self):
        self.assertTrue(COMPOSE.is_file(), "isolated Compose file is missing")
        source = COMPOSE.read_text(encoding="utf-8")
        for required in (
            "ollama/ollama:0.40.24",
            "nginx/nginx-unprivileged:1.30.6-alpine",
            "OLA_RUNTIME_COMMIT",
            "ECR_RUNTIME_COMMIT",
            'network_mode: "service:ollama-test"',
            "ola-ecr-test-data:/data",
            "subnet: 172.30.42.0/24",
            "subnet: 172.31.42.0/24",
            "publisher-netns:",
            "publisher-route-guard:",
            'network_mode: "service:publisher-netns"',
            "ip route del default",
            "DEFAULT_ROUTE_REMOVAL_VERIFIED",
            "NET_ADMIN",
            "OLA_LLM_PROVIDER: ollama",
            "OLA_LLM_MODE: required",
            'OLA_LLM_TIMEOUT: "60"',
            "qwen2.5:0.5b-instruct",
            "OLA_EVIDENCE_V4_KEYRING_JSON",
            "OLA_EVIDENCE_V5_KEYRING_JSON",
            "OLA_API_KEY_PEPPER",
            'restart: "no"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

        ollama_section = source.split("  ollama-test:", 1)[1].split("  ola-test:", 1)[0]
        app_section = source.split("  ola-test:", 1)[1].split("  publisher-netns:", 1)[0]
        namespace_section = source.split("  publisher-netns:", 1)[1].split("  publisher-route-guard:", 1)[0]
        guard_section = source.split("  publisher-route-guard:", 1)[1].split("  publisher-test:", 1)[0]
        publisher_section = source.split("  publisher-test:", 1)[1].split("\nnetworks:", 1)[0]

        self.assertNotIn("ports:", ollama_section)
        self.assertNotIn("ports:", app_section)
        self.assertIn("ecr-private:", ollama_section)
        self.assertIn("ipv4_address: 172.30.42.10", ollama_section)
        self.assertIn('      - "127.0.0.1:18081:8080"', namespace_section)
        self.assertIn("ecr-ingress:", namespace_section)
        self.assertIn("ecr-private:", namespace_section)
        self.assertIn("image: \"ola-ecr-test:", namespace_section)
        self.assertIn("cap_add:", guard_section)
        self.assertIn("NET_ADMIN", guard_section)
        self.assertIn("ip route del default", guard_section)
        self.assertIn('network_mode: "service:publisher-netns"', publisher_section)
        self.assertNotIn("ports:", publisher_section)
        self.assertNotIn("enable_ip_masquerade", source)

        networks_section = source.rsplit("\nnetworks:\n", 1)[1]
        private_network = networks_section.split("  ecr-private:", 1)[1].split("  ecr-ingress:", 1)[0]
        ingress_network = networks_section.split("  ecr-ingress:", 1)[1]
        self.assertIn("internal: true", private_network)
        self.assertNotIn("internal: true", ingress_network)

        for forbidden in (
            "ola-app",
            "ola-publisher",
            "ola-ollama",
            "D:\\OLA\\Runtime\\control-panel",
            "env_file:",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def test_publisher_reverse_proxies_fixed_private_app_ip(self):
        self.assertTrue(NGINX.is_file(), "isolated reverse proxy config is missing")
        source = NGINX.read_text(encoding="utf-8")
        self.assertIn("listen 8080;", source)
        self.assertIn("proxy_pass http://172.30.42.10:8000;", source)
        self.assertNotIn("ollama-test:8000", source)
        self.assertNotIn("https://", source)
        self.assertNotIn("127.0.0.1:8000", source)

    def test_preparation_script_checks_ingress_and_public_egress_separately(self):
        self.assertTrue(PREPARE.is_file(), "isolated preparation script is missing")
        source = PREPARE.read_text(encoding="utf-8")
        for required in (
            "manifests-v2",
            "qwen2.5",
            "0.5b-instruct",
            "Get-FileHash",
            "SHA256",
            "RandomNumberGenerator",
            "OLA_API_KEY_PEPPER",
            "OLA_EVIDENCE_V4_KEYRING_JSON",
            "OLA_EVIDENCE_V5_KEYRING_JSON",
            "docker compose",
            "docker image inspect",
            "ola-dios:b3221a3e2da00daeb6d22a4c88f9202d9e7585bb",
            "org.opencontainers.image.revision",
            "ip route show default",
            "check_ecr_egress.py",
            "/opt/ola-ecr/check_ecr_egress.py",
            "EGRESS_BLOCKED",
            "routeGuardLogText = $routeGuardLog -join",
            '$routeGuardLogText -notmatch "DEFAULT_ROUTE_REMOVAL_VERIFIED"',
            "1.1.1.1",
            "127.0.0.1:18081",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertNotRegex(
            source,
            r"(?i)Write-Output\s+\$env:(?:OLA_API_KEY_PEPPER|OLA_EVIDENCE_V[45]_KEYRING_JSON)",
        )


    def test_egress_probe_is_direct_tcp_and_fails_closed(self):
        self.assertTrue(EGRESS_SCRIPT.is_file(), "network egress probe is missing")
        source = EGRESS_SCRIPT.read_text(encoding="utf-8")
        for required in ("connect_ex", "1.1.1.1", "443", "EGRESS_BLOCKED", "EGRESS_REACHABLE"):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertIn("return 1", source)
        self.assertIn("return 0", source)
    def test_smoke_harness_performs_real_llm_preflight_and_preserves_receipts(self):
        self.assertTrue(SMOKE.is_file(), "isolated smoke harness is missing")
        source = SMOKE.read_text(encoding="utf-8")
        for required in (
            "SessionLocal",
            "api_key_fingerprint",
            "/nina-run",
            "/evidence/",
            "safe_expression",
            'TASK = "Calculate 17 * 23 and return the exact result."',
            "llm_agent",
            "qwen2.5:0.5b-instruct",
            "real_llm",
            "response_ids",
            "decision_report",
            "verify_chain",
            "391",
            "Human Gate",
            "NOT_AUTHORIZED",
            "artifacts",
            "attempt_id",
            "runtime_summary",
            "run_evidence_diagnostics",
            "summarize_run_evidence",
            "execution_error",
            "verify_ui_assets",
            "panel_assets",
            "ui_run_response",
            "sha256",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertLess(source.index("preliminary_ids"), source.index("validate_run_response(body)"))
        self.assertNotRegex(
            source,
            r"(?i)(?:print|write_text|write_bytes)\([^\n]*api_key[^\n]*\)",
        )


    def test_bundle_exporter_uses_real_receipt_and_tamper_checks(self):
        self.assertTrue(EXPORT.is_file(), "evidence bundle exporter is missing")
        source = EXPORT.read_text(encoding="utf-8")
        for required in (
            "buildEvidenceBundle",
            "serializeEvidenceBundle",
            "verifyEvidenceBundle",
            "ui_run_response",
            "evidence_records",
            "manifest_authenticity",
            "signature_note",
            "tampered_bundle",
            'flag: "wx"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
    def test_acceptance_orchestrator_requires_five_unique_fresh_runs(self):
        source = PREPARE.read_text(encoding="utf-8")
        for required in (
            "[ValidateRange(1, 5)]",
            "$AcceptanceRuns",
            'ECR_RUN_KIND=',
            "acceptance-summary-",
            "unique_run_ids",
            "required_runs = $AcceptanceRuns",
            "pass_count = $passCount",
            "$runSummary.response_id_count -eq 6",
            '$runSummary.nina -eq "VERIFIED"',
            '$runSummary.igor -eq "VERIFIED"',
            '$runSummary.replay -eq "VERIFIED"',
            '$runSummary.independent_chain -eq "VERIFIED"',
            '$runSummary.external_actions -eq "NOT_AUTHORIZED"',
            '$acceptanceStatus = if ($allRunsPass) { "PASS" } else { "NO_GO" }',
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

    def test_test_image_overlays_exact_branch_sources_on_verified_base_image(self):
        dockerfile = ROOT / "Dockerfile.ecr"
        self.assertTrue(dockerfile.is_file(), "verified-base overlay Dockerfile is missing")
        source = dockerfile.read_text(encoding="utf-8")
        for required in (
            "ola-dios:b3221a3e2da00daeb6d22a4c88f9202d9e7585bb",
            "ARG OLA_SOURCE_COMMIT",
            "org.opencontainers.image.revision",
            "/app/ola-build-info.json",
            "COPY app /app/app",
            "COPY web /app/web",
            "COPY scripts/check_ecr_egress.py /opt/ola-ecr/check_ecr_egress.py",
            "USER ola",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertNotIn("python.org", source)
        self.assertIn("dockerfile: Dockerfile.ecr", COMPOSE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()