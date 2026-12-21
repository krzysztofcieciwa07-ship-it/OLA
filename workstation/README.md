# OLA Workstation Verification Kit

Source: https://github.com/krzysztofcieciwa07-ship-it/OLA

This is a local verification kit, not a desktop installer. It builds the exact signed source commit, runs the test suite in a disposable Python test container (the production image intentionally does not contain pytest), starts the source-labelled OLA image, verifies /health and source-bound /readyz, runs an agent task, checks the independent evidence verifier, and confirms that the append-only database guard rejects tampering.

Run from the repository root in PowerShell:

    $env:OLA_WORKSTATION_SOURCE_SHA = "<40-character signed commit SHA>"
    $env:OLA_SIGNER_FINGERPRINT = "<trusted GPG signer fingerprint>"
    $env:OLA_API_KEY_PEPPER = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
    .\workstation\OLA-Workstation.ps1

The signer fingerprint must be obtained from a trusted source and approved by the operator. Do not copy a fingerprint from an unverified repository change. The API-key pepper is generated locally for this verification run and must not be committed.

Evidence is written to a unique workstation-evidence-<run-token> directory. Verify the newest completed run with:

    .\workstation\verify.ps1

Or verify a specific run:

    .\workstation\verify.ps1 -EvidenceDir ".\workstation-evidence-<run-token>"

The verification kit removes its temporary OLA container when it finishes. It does not create a desktop shortcut, keep OLA running as a user application, or configure a real LLM provider. A separate launcher/install flow is required for those user-facing behaviours.

Status semantics: VERIFIED means the listed local checks passed; BLOCKED means a required condition failed; UNKNOWN means evidence was not collected. A local READY result does not by itself claim that every OLA/NINA/IGOR capability or any live payment flow is production-verified.
