from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DockerImageContractTests(unittest.TestCase):
    def test_python_source_version_and_sha256_are_pinned(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM alpine:3.24", dockerfile)
        self.assertIn("ARG PYTHON_VERSION=3.13.18", dockerfile)
        self.assertIn(
            "ARG PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68",
            dockerfile,
        )
        self.assertIn("gpg --batch --verify /tmp/python.tar.xz.asc /tmp/python.tar.xz", dockerfile)

    def test_expat_patch_is_applied_before_cpython_compile_and_regression_runs(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        patch = (ROOT / "docker/patches/cpython-3.13.18-expat-cve-2026-137992.patch").read_text(encoding="utf-8")
        self.assertIn("patch --fuzz=0 -p1 < /tmp/cpython-expat-fix.patch", dockerfile)
        self.assertLess(dockerfile.index("patch --fuzz=0"), dockerfile.index("./configure"))
        self.assertLess(dockerfile.index("./configure"), dockerfile.index("make -j"))
        self.assertIn("python3 /tmp/verify_expat_attlist_fix.py", dockerfile)
        self.assertIn("-  if (value || isId) {", patch)
        self.assertIn("+  NAMED *const nameFound", patch)
        self.assertIn("EXPAT_CVE_2026_137992=PATCHED_AND_PERFORMANCE_CHECK_PASS", (ROOT / "docker/verify_expat_attlist_fix.py").read_text(encoding="utf-8"))

    def test_runtime_keeps_nonroot_user_and_minimal_app_permissions(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("adduser -S -D -H -u 10001 -G ola ola", dockerfile)
        self.assertIn("chmod -R a-w /app", dockerfile)
        self.assertIn("chown -R ola:ola /data", dockerfile)
        self.assertIn("USER ola", dockerfile)
        self.assertIn("OLA_BUILD_INFO_PATH=/app/ola-build-info.json", dockerfile)

    def test_final_gate_blocks_high_critical_findings_on_exact_saved_image(self):
        workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
        self.assertIn("name: Trivy blocking scan of the exact exported release image archive", workflow)
        self.assertIn("input: ola-release-image.tar", workflow)
        self.assertIn("severity: CRITICAL,HIGH", workflow)
        self.assertIn('exit-code: "1"', workflow)
        self.assertIn("ignore-unfixed: false", workflow)
        self.assertIn("version: v0.77.0", workflow)
        self.assertIn("ola-release-image.spdx.json", workflow)


if __name__ == "__main__":
    unittest.main()
