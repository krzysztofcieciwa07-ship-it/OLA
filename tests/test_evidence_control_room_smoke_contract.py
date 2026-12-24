from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "deploy" / "evidence-control-room" / "compose.yaml"
NGINX = ROOT / "deploy" / "evidence-control-room" / "nginx.conf"
PREPARE = ROOT / "scripts" / "prepare_evidence_control_room.ps1"
SMOKE = ROOT / "scripts" / "evidence_control_room_smoke.py"


class EvidenceControlRoomRuntimeContractTests(unittest.TestCase):
    def test_isolated_compose_uses_private_test_services_and_loopback_only(self):
        self.assertTrue(COMPOSE.is_file(), "isolated Compose file is missing")
        source = COMPOSE.read_text(encoding="utf-8")
        for required in (
            "ollama/ollama:0.40.24",
            "nginx/nginx-unprivileged:1.30.6-alpine",
            "OLA_RUNTIME_COMMIT",
            "ECR_RUNTIME_COMMIT",
            'network_mode: "service:ollama-test"',
            '      - "127.0.0.1:18081:8080"',
            "ola-ecr-test-data:/data",
            'com.docker.network.bridge.enable_ip_masquerade: "false"',
            "OLA_LLM_PROVIDER: ollama",
            "OLA_LLM_MODE: required",
            "qwen2.5:0.5b-instruct",
            "OLA_EVIDENCE_V4_KEYRING_JSON",
            "OLA_EVIDENCE_V5_KEYRING_JSON",
            "OLA_API_KEY_PEPPER",
            "publisher-test:",
            'restart: "no"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

        ollama_section = source.split("  ollama-test:", 1)[1].split("  ola-test:", 1)[0]
        publisher_section = source.split("  publisher-test:", 1)[1].split("networks:", 1)[0]
        self.assertNotIn("ports:", ollama_section)
        self.assertNotIn("internal: true", source)
        self.assertIn('      - "127.0.0.1:18081:8080"', publisher_section)

        for forbidden in (
            "ola-app",
            "ola-publisher",
            "ola-ollama",
            "D:\\OLA\\Runtime\\control-panel",
            "env_file:",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def test_publisher_reverse_proxies_the_app_on_the_private_network(self):
        self.assertTrue(NGINX.is_file(), "isolated reverse proxy config is missing")
        source = NGINX.read_text(encoding="utf-8")
        self.assertIn("listen 8080;", source)
        self.assertIn("proxy_pass http://ollama-test:8000;", source)
        self.assertNotIn("https://", source)
        self.assertNotIn("127.0.0.1:8000", source)

    def test_preparation_script_copies_and_verifies_model_without_echoing_secrets(self):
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
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertNotRegex(
            source,
            r"(?i)Write-Output\s+\$env:(?:OLA_API_KEY_PEPPER|OLA_EVIDENCE_V[45]_KEYRING_JSON)",
        )

    def test_smoke_harness_performs_real_llm_preflight_and_preserves_receipts(self):
        self.assertTrue(SMOKE.is_file(), "isolated smoke harness is missing")
        source = SMOKE.read_text(encoding="utf-8")
        for required in (
            "SessionLocal",
            "api_key_fingerprint",
            "/nina-run",
            "/evidence/",
            "safe_expression",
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
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertNotRegex(
            source,
            r"(?i)(?:print|write_text|write_bytes)\([^\n]*api_key[^\n]*\)",
        )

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
            "USER ola",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)
        self.assertNotIn("python.org", source)
        self.assertIn("dockerfile: Dockerfile.ecr", COMPOSE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()