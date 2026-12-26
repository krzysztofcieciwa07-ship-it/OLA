# OLA di-OS Desktop Launcher (Windows)

## Purpose

The desktop launcher starts the local OLA runtime and opens its web interface in a standalone Edge/Chrome app window when one of those browsers is installed; otherwise it uses the default browser. It is a local application, not a hosted SaaS endpoint.

## Supported host and prerequisites

- The current executable targets Windows x64 (win-x64). Windows on ARM is not supported by this build.
- Install Docker Desktop before running the launcher. Docker Desktop must be configured for Linux containers with a working WSL 2 backend and hardware virtualization enabled.
- The signed-in Windows user must be allowed to access the Docker Engine. The launcher itself does not request administrator elevation; installing Docker Desktop or enabling Windows virtualization features may require administrator approval.
- The first launch requires internet access to GitHub (commit metadata and source archive), the container registry (runtime images), and the Ollama model registry. The model is then kept in the local Docker volume. The local chat path does not require an OpenAI API key.
- TCP port 8000 on loopback must be available to the OLA container. The local panel is bound only to 127.0.0.1.
- Edge or Chrome is used for the app-style browser window when installed; otherwise the default browser is opened.

The launcher checks Docker CLI/Compose availability and Linux-container mode. 
**Windows publisher warning:** the current EXE is not Authenticode-signed. Windows SmartScreen may therefore show an unknown-publisher or reputation warning after download. The SHA-256 file verifies file integrity but does not authenticate the publisher. A frictionless public release requires an Authenticode code-signing certificate and a signing step in the release workflow.

It does not install Docker Desktop, configure WSL 2, enable virtualization, or change Windows security settings.

## Runtime layout

- OLA-Desktop.exe is a self-contained .NET 10 Windows executable. It embeds workstation/OLA-Desktop.ps1 and displays launch progress.
- The launcher verifies that the current main commit is signed and verified by GitHub, and that the commit author is the expected repository owner before downloading the exact SHA archive.
- Docker Compose builds the OLA API image from that exact source SHA.
- Ollama runs as a private Compose service. Its API port is not published to the host.
- The OLA API is published only on 127.0.0.1:8000.
- The OLA service is attached only to an internal Docker network with no external egress. Ollama has a separate egress network for model downloads; its API remains private and is not published to the host.
- The local model is qwen2.5:0.5b-instruct; it is a deliberately small CPU-compatible bootstrap model and can be replaced with a stronger model later.
- SQLite data and Ollama model files persist in the ola-data and ollama-data Docker volumes.

## First launch

1. Confirm the host prerequisites above and start Docker Desktop in Linux-container mode (not Windows-container mode).
2. Confirm that TCP port 8000 is not occupied by an unrelated service.
3. Run OLA-Desktop.exe.
4. The launcher verifies the signed source commit and downloads that exact source snapshot.
5. Before starting containers, it installs OLA di-OS and OLA di-OS - Zatrzymaj shortcuts. The Stop shortcut is therefore available even if a later build, model download, or smoke test fails.
6. It builds the OLA image, starts Ollama, downloads the pinned model, initializes one local tenant/API key, checks /readyz, tests the chat endpoint, runs a NINA/IGOR evidence smoke test, and opens http://127.0.0.1:8000.

No OpenAI API key is required for the local bootstrap chat path.

## Local credentials

The API key, API-key pepper, and V4/V5 evidence key material are generated locally. The launcher stores them as DPAPI-protected values in:

%LOCALAPPDATA%\OLA-di-OS\secrets.dpapi.json

The launcher log is stored separately at %LOCALAPPDATA%\OLA-di-OS\launcher.log (with one rotated backup). It does not include the raw API key or evidence key material.

The raw API key is passed to the browser in a URL fragment. The page reads it into the password field and immediately removes the fragment from browser history. The key is not stored in localStorage.

## Controls

- OLA di-OS starts the containers (if needed) and opens the local panel.
- OLA di-OS - Zatrzymaj stops the OLA and Ollama containers without deleting data or model volumes.

The launcher never uses docker compose down --volumes on the user's machine. Removing the launcher does not imply deleting application data.

## Security boundaries

- Release commits must have a valid GitHub-verified signature and an author login in the explicit allowlist: `krzys167-crypto` or `krzysztofcieciwa07-ship-it`.

- No container ports other than OLA's loopback-bound HTTP port 8000 are published.
- The Ollama HTTP URL is permitted only for the exact internal Docker hostname ollama and port 11434.
- Raw chat responses are marked COMPLETED_UNVERIFIED; model output is not treated as an independently verified result.
- Human Gate remains fail-closed. The launch smoke test verifies that the decision remains REVIEW; it does not approve execution, deployment, payments, or transfers.
- The local smoke test is an operational bootstrap check, not a production certification.
- The small Qwen model is a baseline runtime provider. Its answer quality is not represented as equivalent to a larger hosted model.

## Updates

Each Windows launcher build embeds the exact source commit SHA. On first install or deliberate update, the launcher verifies the GitHub commit signature and expected author, fetches the signed Git tree, recomputes every Git blob SHA-1 from the downloaded archive, and rejects any missing, extra, or mismatched file. It then stores a DPAPI-protected SHA-256 source-tree manifest. Ordinary starts verify that local manifest without contacting GitHub; a newer signed launcher release is required for a deliberate source update.
