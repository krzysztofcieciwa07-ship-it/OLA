from pathlib import Path
import ast
import os
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def test_desktop_compose_is_local_only_and_uses_allowlisted_ollama():
    compose = (ROOT / "deploy" / "desktop" / "compose.yaml").read_text(encoding="utf-8")
    assert "ollama/ollama:0.40.25" in compose
    assert "@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d" in compose
    assert "qwen2.5:0.5b-instruct" in compose
    assert "context: ." in compose
    assert "127.0.0.1:8000:8080" in compose
    assert "OLA_OLLAMA_HTTP_ALLOWED_HOSTS: ollama" in compose
    assert "NINA_CHAT_PROVIDER: ollama" in compose
    assert "OLA_LLM_MODE: required" in compose
    assert "11434:11434" not in compose
    assert "internal: true" in compose
    assert "ollama-egress" in compose
    assert "OLA_API_KEY_PEPPER: ${OLA_API_KEY_PEPPER:?" in compose
    assert "OLA_EVIDENCE_V4_KEYRING_JSON" in compose
    assert "OLA_EVIDENCE_V5_KEYRING_JSON" in compose




def test_desktop_host_port_is_published_by_hardened_proxy_not_internal_backend():
    compose = (ROOT / "deploy" / "desktop" / "compose.yaml").read_text(encoding="utf-8")
    proxy = (ROOT / "deploy" / "desktop" / "nginx.conf").read_text(encoding="utf-8")
    app_service = compose.split("\n  ola:\n", 1)[1].split("\n  ola-publisher:\n", 1)[0]
    publisher_service = compose.split("\n  ola-publisher:\n", 1)[1].split("\nnetworks:\n", 1)[0]

    assert "ports:" not in app_service
    assert "internal: true" in compose
    assert 'com.docker.network.bridge.enable_ip_masquerade: "false"' in compose
    assert "127.0.0.1:8000:8080" in publisher_service
    assert "nginx/nginx-unprivileged:1.30.6-alpine@sha256:ea4fd7ab5a8dc6348c18240bd3546f355f8373cd8f112580f7d8bd8ff5a74772" in publisher_service
    assert "read_only: true" in publisher_service
    assert "no-new-privileges:true" in publisher_service
    assert "cap_drop:" in publisher_service and "ALL" in publisher_service
    assert "ola-private" in publisher_service and "ola-publish" in publisher_service
    assert "listen 8080;" in proxy
    assert "proxy_pass http://ola:8000;" in proxy
    assert "proxy_buffering off;" in proxy


def test_desktop_compose_workflow_checks_publisher_binding_and_no_egress():
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    assert "docker port ola-publisher 8080/tcp" in workflow
    assert "docker port ola-app" in workflow
    assert "OLA_APP_EGRESS=BLOCKED" in workflow
    assert "OLA_PUBLISHER_EGRESS=BLOCKED" in workflow



def test_bootstrap_script_imports_app_when_run_outside_repository(tmp_path):
    script = ROOT / "scripts" / "bootstrap_local_tenant.py"
    env = os.environ.copy()
    env.pop("OLA_BOOTSTRAP_TENANT_ID", None)
    env.pop("OLA_BOOTSTRAP_API_KEY", None)

    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert result.returncode != 0
    assert "OLA_BOOTSTRAP_TENANT_ID and OLA_BOOTSTRAP_API_KEY are required" in result.stderr
    assert "ModuleNotFoundError" not in result.stderr


def test_desktop_launcher_requires_signed_verified_source_and_stores_dpapi_secrets():
    launcher = (ROOT / "workstation" / "OLA-Desktop.ps1").read_text(encoding="utf-8")
    assert "verification.verified -ne $true" in launcher
    assert 'verification.reason -ne "valid"' in launcher
    assert '$author -notin $ExpectedAuthors' in launcher
    assert '$ExpectedAuthors = @("krzys167-crypto", "krzysztofcieciwa07-ship-it")' in launcher
    assert "Protect-LocalValue" in launcher
    assert "ConvertFrom-SecureString" in launcher
    assert "source_tree_digest_protected" in launcher
    assert "Get-SourceTreeDigest" in launcher
    assert "Get-ChildItem -Path $SourceRoot -File -Recurse -Force" in launcher
    assert "DPAPI-protected installation manifest" in launcher
    assert "docker compose down --volumes" not in launcher
    assert "OLA-Desktop.exe" in launcher
    assert "OLA di-OS.lnk" in launcher
    assert "Start-Process -FilePath $url" in launcher
    assert 'Verb = "runas"' not in launcher
    assert "iex " not in launcher.lower()
    assert "docker compose" in launcher
    assert 'docker info --format "{{.OSType}}"' in launcher
    assert 'must be switched to Linux containers' in launcher
    assert "Linux-container mode (not Windows-container mode)" in (ROOT / "docs" / "desktop-launcher.md").read_text(encoding="utf-8")
    assert '$LauncherLogPath = Join-Path $DataRoot "launcher.log"' in launcher
    assert "Add-Content -LiteralPath $LauncherLogPath" in launcher
    runtime_shortcut_call = launcher.index("    Ensure-DesktopShortcut\n", launcher.index("try {"))
    runtime_start_call = launcher.index('    Invoke-Compose @("up", "-d", "--build")')
    assert runtime_shortcut_call < runtime_start_call


def test_desktop_launcher_keeps_ollama_internal_and_checks_nina_igor():
    launcher = (ROOT / "workstation" / "OLA-Desktop.ps1").read_text(encoding="utf-8")
    assert 'Invoke-RestMethod -Uri "http://127.0.0.1:$Port/readyz"' in launcher
    assert '$nina.nina.status -ne "VERIFIED"' in launcher
    assert '$nina.igor.status -ne "VERIFIED"' in launcher
    assert '$nina.provenance.status -ne "VERIFIED"' in launcher
    assert '$nina.replay_verification.status -ne "VERIFIED"' in launcher
    assert '$nina.policy.status -ne "VERIFIED"' in launcher
    assert '$nina.human_gate.status -ne "BLOCK"' in launcher
    assert '"--expected-provider", "ollama"' in launcher
    assert '"--expected-invocation-type", "real_llm"' in launcher


def test_web_ui_bootstraps_api_key_from_fragment_and_removes_it_from_history():
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert "new URLSearchParams(window.location.hash.slice(1))" in page
    assert 'bootstrapFragment.get("api_key")' in page
    assert "history.replaceState(null" in page
    assert "localStorage.setItem" not in page
    assert 'requested_tools:["safe_expression","llm_agent"]' in page


def test_runtime_image_contains_local_tenant_bootstrap():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "scripts/bootstrap_local_tenant.py" in dockerfile


def test_bootstrap_script_hashes_api_key_and_never_prints_raw_secret():
    bootstrap = (ROOT / "scripts" / "bootstrap_local_tenant.py").read_text(encoding="utf-8")
    assert "api_key_fingerprint(raw_key)" in bootstrap
    assert "OLA_BOOTSTRAP_API_KEY" in bootstrap
    assert '"api_key_created"' not in bootstrap
    tree = ast.parse(bootstrap)
    print_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
    ]
    assert not any(
        any(isinstance(child, ast.Name) and child.id == "raw_key" for child in ast.walk(argument))
        for call in print_calls
        for argument in call.args
    )
    assert "another tenant" in bootstrap


def test_bootstrap_local_tenant_creates_idempotent_hashed_key(monkeypatch, capsys):
    import uuid

    from sqlalchemy import select

    from app.api_key_hashing import api_key_fingerprint
    from app.database import SessionLocal
    from app.models import ApiKey, Tenant
    from scripts.bootstrap_local_tenant import main

    tenant_id = str(uuid.uuid4())
    raw_key = "a" * 64
    monkeypatch.setenv("OLA_BOOTSTRAP_TENANT_ID", tenant_id)
    monkeypatch.setenv("OLA_BOOTSTRAP_API_KEY", raw_key)

    assert main() == 0
    output = capsys.readouterr().out
    assert raw_key not in output

    with SessionLocal() as db:
        tenant = db.get(Tenant, tenant_id)
        keys = db.scalars(
            select(ApiKey).where(ApiKey.tenant_id == tenant_id)
        ).all()
    assert tenant is not None
    assert len(keys) == 1
    assert keys[0].key_hash == api_key_fingerprint(raw_key)
    assert raw_key not in keys[0].key_hash

    assert '"api_key_created"' not in output

    assert main() == 0
    retry_output = capsys.readouterr().out
    assert '"api_key_created"' not in retry_output
    with SessionLocal() as db:
        keys_after_retry = db.scalars(
            select(ApiKey).where(ApiKey.tenant_id == tenant_id)
        ).all()
    assert len(keys_after_retry) == 1


def test_windows_launcher_is_self_contained_and_embeds_the_startup_script():
    project = (ROOT / "workstation" / "launcher" / "OLA-Desktop.csproj").read_text(encoding="utf-8")
    program = (ROOT / "workstation" / "launcher" / "Program.cs").read_text(encoding="utf-8")
    assert "<OutputType>WinExe</OutputType>" in project
    assert "<TargetFramework>net10.0-windows</TargetFramework>" in project
    assert "<SelfContained>true</SelfContained>" in project
    assert 'LogicalName="OLA-Desktop.ps1"' in project
    assert 'GetManifestResourceStream("OLA-Desktop.ps1")' in program
    assert 'GetCustomAttributes<AssemblyMetadataAttribute>()' in program
    assert 'startInfo.Environment["OLA_LAUNCHER_EXE"]' in program
    assert 'startInfo.Environment["OLA_LAUNCHER_RELEASE_SHA"]' in program
    assert 'startInfo.Environment["OLA_DESKTOP_ACTION"]' in program
    assert "OLAReleaseSha" in project
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    assert "actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73" in workflow
    assert 'dotnet-version: "10.0.x"' in workflow
    assert "internal static bool TryGetReleaseSha" in program
    assert "Program.TryGetReleaseSha(out var releaseSha)" in program
    assert "UseShellExecute = false" in program
    assert 'Verb = "runas"' not in program
    assert '--self-test' in program

def test_desktop_compose_workflow_pulls_model_before_readiness_gate():
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    assert workflow.index("name: Pull the pinned local Ollama model") < workflow.index(
        "name: Verify OLA readiness for the exact source commit"
    )


def test_windows_release_workflow_passes_expected_sha_to_release_verification():
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    release_step = workflow.split("name: Resolve signed release source SHA", 1)[1].split(
        "name: Build self-contained OLA desktop launcher", 1
    )[0]
    assert "EXPECTED_SHA: ${{ github.event.pull_request.head.sha || github.sha }}" in release_step
    assert '$metadata.author.login -notin @("krzys167-crypto", "krzysztofcieciwa07-ship-it")' in release_step

def test_desktop_compose_e2e_publishes_success_proof_for_pull_requests():
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    proof_step = workflow.split("name: Upload desktop runtime proof", 1)[1].split(
        "name: Capture runtime logs on failure", 1
    )[0]
    assert "if: success()" in proof_step
    assert "github.event_name == 'push'" not in proof_step
    assert "ola-desktop-runtime-proof.json" in proof_step

def test_desktop_compose_e2e_keyring_ids_match_compose_active_key_ids():
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    compose = (ROOT / "deploy" / "desktop" / "compose.yaml").read_text(encoding="utf-8")
    for suffix in ("V4", "V5"):
        key_id = f"local-v{suffix[1:]}"
        assert f'"{key_id}"' in workflow
        assert f"OLA_EVIDENCE_{suffix}_ACTIVE_KEY_ID: {key_id}" in compose



def test_desktop_model_detection_is_idempotent_and_stop_checks_docker_results():
    launcher = (ROOT / "workstation" / "OLA-Desktop.ps1").read_text(encoding="utf-8")
    assert "$modelListExitCode = $LASTEXITCODE" in launcher
    assert "$hasModel = @($modelList | Where-Object" in launcher
    assert "if ($modelListExitCode -ne 0 -or -not $hasModel)" in launcher
    assert '$runningContainers = @(& docker ps --format "{{.Names}}" 2>$null)' in launcher
    assert '$containersToStop = @($runningContainers | Where-Object { $_ -in @("ola-app", "ola-ollama") })' in launcher
    assert "if ($LASTEXITCODE -ne 0) {" in launcher
    assert "Docker could not stop the OLA containers." in launcher


def test_windows_launcher_bounds_the_interactive_log_buffer():
    program = (ROOT / "workstation" / "launcher" / "Program.cs").read_text(encoding="utf-8")
    assert "MaxLogCharacters = 120_000" in program
    assert "_log.TextLength > MaxLogCharacters" in program
    assert "_log.SelectedText = string.Empty" in program
    assert "_log.ScrollToCaret()" in program


def test_bootstrap_output_does_not_log_tenant_identifier(monkeypatch, capsys):
    import uuid

    tenant_id = str(uuid.uuid4())
    monkeypatch.setenv("OLA_BOOTSTRAP_TENANT_ID", tenant_id)
    monkeypatch.setenv("OLA_BOOTSTRAP_API_KEY", "b" * 64)

    from scripts.bootstrap_local_tenant import main

    assert main() == 0
    output = capsys.readouterr().out
    assert tenant_id not in output
    assert "api_key_created" not in output
    assert "b" * 64 not in output


def test_chat_endpoint_sanitizes_unhandled_runtime_errors(monkeypatch):
    import pytest
    from fastapi import HTTPException
    import app.main as main_module

    monkeypatch.setattr(main_module, "tenant_from_key", lambda _raw_key: "tenant-fixture")

    def fail_with_sensitive_detail(_tenant_id, _messages):
        raise RuntimeError("private filesystem path and internal stack detail")

    monkeypatch.setattr(main_module, "chat", fail_with_sensitive_detail)
    with pytest.raises(HTTPException) as raised:
        main_module.chat_endpoint(
            {"messages": [{"role": "user", "content": "hello"}]},
            "fixture-api-key",
        )

    assert raised.value.status_code == 503
    assert raised.value.detail == "chat runtime unavailable"
    assert "private filesystem path" not in str(raised.value)


def test_openai_optional_workflows_skip_credential_validation_when_unavailable():
    workflow_paths = [
        ROOT / ".github" / "workflows" / "nina-real-runtime-provenance.yml",
        ROOT / ".github" / "workflows" / "e2e.yml",
        ROOT / ".github" / "workflows" / "ola-product-gate.yml",
    ]
    for path in workflow_paths:
        workflow = path.read_text(encoding="utf-8")
        step = workflow.split(
            "name: Require and validate OpenAI credential for first-party runtime gate",
            1,
        )[1].split(chr(10) + "      - name:", 1)[0]
        assert "if: ${{ env.OPENAI_AVAILABLE == 'true' }}" in step


def test_desktop_startup_readiness_waits_longer_than_observed_cold_start():
    launcher = (ROOT / "workstation" / "OLA-Desktop.ps1").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "ola-desktop-launcher.yml").read_text(encoding="utf-8")
    assert "$readyDeadline = (Get-Date).AddMinutes(6)" in launcher
    assert "deadline=$((SECONDS + 360))" in workflow
    assert "--noproxy '*'" in workflow
    assert "docker port ola-app" in workflow


def test_chat_endpoint_sanitizes_block_reason_from_provider(monkeypatch):
    import app.main as main_module

    monkeypatch.setattr(main_module, "tenant_from_key", lambda _raw_key: "tenant-fixture")
    monkeypatch.setattr(
        main_module,
        "chat",
        lambda _tenant_id, _messages: {
            "status": "BLOCK",
            "reason": "private stack trace and filesystem path",
        },
    )
    result = main_module.chat_endpoint(
        {"messages": [{"role": "user", "content": "hello"}]},
        "fixture-api-key",
    )
    assert result == {"status": "BLOCK", "reason": "chat provider unavailable"}


def test_ollama_chat_sanitizes_configuration_exception(monkeypatch):
    import app.agent_runtime as agent_runtime
    from app.chat_runtime import _chat_with_ollama

    def fail_with_sensitive_detail(_base_url):
        raise RuntimeError("private filesystem path and internal stack detail")

    monkeypatch.setattr(agent_runtime, "_validate_ollama_base_url", fail_with_sensitive_detail)
    result = _chat_with_ollama("tenant-fixture", [], "local-model")
    assert result == {
        "status": "BLOCK",
        "reason": "Ollama provider configuration is invalid",
    }
