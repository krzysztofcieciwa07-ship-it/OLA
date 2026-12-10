# B5 — invoice.verify real-model spike

This document describes the standalone invoice spike for the pinned `invoice.verify/1.0.0` capability. It does **not** complete IGOR verification, signed report approval, protected PDF storage, or the paid-order end-to-end rollout.

## 1. Pinned contract and calculation policy

The spike calls `business_runtime.run_invoice_verify_text()` directly. The runtime requires:

- `OLA_LLM_MODE=required`;
- `OLA_LLM_PROVIDER=ollama` or `openai`;
- an explicitly pinned `OLA_LLM_MODEL`;
- `OPENAI_API_KEY` for OpenAI, or an approved local/allowlisted `OLLAMA_BASE_URL` for Ollama.

For the Windows local run below, the selected model is `qwen3.5:4b`. The corresponding Ollama library tag is documented at <https://ollama.com/library/qwen3.5>.

The model returns structured extraction only. OLA recomputes net, VAT, and gross with `Decimal`; it does not trust model arithmetic. The current policy rounds VAT on each VAT-rate subtotal using `ROUND_HALF_UP` to two decimals (`per_vat_rate_subtotal_half_up`). Other accounting policies may differ; real invoices must be checked against owner-verified expected values.

Every business result includes the input SHA-256, canonical result SHA-256, provider/model profile digest, prompt digest, response digest, response reference, unresolved items, discrepancies, recommendation, and `payment_action: NONE`.

For Ollama responses without a provider-native response ID, provenance labels the response reference as a SHA-256 digest reference and sets `response_id_is_provider_native: false`. It is not presented as a provider-issued identifier.

`BUSINESS_RESULT_READY` means structured extraction and deterministic calculation produced a digest-bound object. It does not mean IGOR verified it, a report was approved, or the customer may receive it. The standalone spike does not access the database, create a paid order, append Evidence, or consume an approval.

## 2. Synthetic sample and real invoice data

A fully synthetic example is checked in at:

`docs/examples/invoice_verify_cases.synthetic.json`

It contains fictional supplier and invoice details only. It is suitable for validating the CLI contract, not for proving that the model reads real business invoices correctly.

**Never commit a real customer's invoice text or expected invoice values.** Keep real pilot cases in a protected local directory, outside the repository. Copy the sample JSON to that directory, replace its synthetic text and expected values with owner-verified test data, and keep the resulting case file out of Git.

Expected money values must be decimal strings such as `"100.00"`. Supported comparison fields: `supplier`, `invoice_number`, `currency`, `issue_date`, `net`, `vat`, `gross`, `verification_status`, `recommendation`, and `payment_action`.

## 3. Windows PowerShell run

Run from the repository root in Windows PowerShell. Start the Ollama desktop service first and make sure it responds locally.

The commands below use the actual CLI:

```powershell
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Create an isolated Python 3.12 environment if it does not exist.
if (-not (Test-Path '.\.venv\Scripts\python.exe')) {
    $PyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($PyLauncher) {
        & $PyLauncher.Source -3.12 -m venv .venv
    } else {
        & python -m venv .venv
    }
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python 3.12 virtual environment.' }
}

$Python = (Resolve-Path '.\.venv\Scripts\python.exe').Path
$PythonVersion = (& $Python --version 2>&1 | Out-String).Trim()
if ($PythonVersion -notmatch '^Python 3\.12\.') {
    throw "Python 3.12 is required; found: $PythonVersion"
}

& $Python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }

$OllamaCommand = (Get-Command ollama -ErrorAction Stop).Source
$Model = 'qwen3.5:4b'
$ModelInventory = (& $OllamaCommand list 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw 'Ollama is not responding. Start the Ollama service and retry.' }
if ($ModelInventory -notmatch [regex]::Escape($Model)) {
    & $OllamaCommand pull $Model
    if ($LASTEXITCODE -ne 0) { throw "Could not pull Ollama model $Model." }
}

$env:OLA_LLM_MODE = 'required'
$env:OLA_LLM_PROVIDER = 'ollama'
$env:OLA_LLM_MODEL = $Model
$env:OLLAMA_BASE_URL = 'http://127.0.0.1:11434'

# Start with the fictional sample. For real invoices, use a protected local copy.
$Cases = (Resolve-Path 'docs\examples\invoice_verify_cases.synthetic.json').Path
$OutputDir = Join-Path $PWD 'artifacts\invoice-verify'
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$Output = Join-Path $OutputDir 'invoice-spike-report.json'
$ReceiptPath = Join-Path $OutputDir 'powershell-run-receipt.json'

$SourceCommit = (& git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not read the source Git commit.' }
$CasesSha256 = (Get-FileHash $Cases -Algorithm SHA256).Hash.ToLowerInvariant()

& $Python 'scripts\spike_invoice_verify.py' --cases $Cases --output $Output
$SpikeExitCode = $LASTEXITCODE
if (-not (Test-Path $Output)) { throw 'The spike did not write its JSON report.' }

$Report = Get-Content -Raw -Path $Output | ConvertFrom-Json
$Report | Format-List schema, invoice_count, read_correctly, incorrect_or_failed, systematic

$OutputSha256 = (Get-FileHash $Output -Algorithm SHA256).Hash.ToLowerInvariant()
$Receipt = [ordered]@{
    schema = 'ola.invoice-verify-powershell-run.v1'
    captured_at_utc = [DateTime]::UtcNow.ToString('o')
    source_commit = $SourceCommit
    provider = 'ollama'
    model = $Model
    cases_file_name = (Split-Path $Cases -Leaf)
    cases_sha256 = $CasesSha256
    report_file_name = (Split-Path $Output -Leaf)
    report_sha256 = $OutputSha256
    invoice_count = [int]$Report.invoice_count
    read_correctly = [int]$Report.read_correctly
    incorrect_or_failed = [int]$Report.incorrect_or_failed
    process_exit_code = [int]$SpikeExitCode
}
$Receipt | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path $ReceiptPath
Get-FileHash $ReceiptPath -Algorithm SHA256 | Format-List Algorithm, Hash, Path

if ($SpikeExitCode -ne 0 -or $Report.incorrect_or_failed -ne 0) {
    throw "Invoice spike did not pass. Inspect the report at $Output; do not treat this as acceptance."
}
```

Before a case can count as correctly read, the spike independently checks that the reported input digest matches the exact input text, recomputes the canonical business-result digest, validates the provider/model profile digest and prompt/response SHA-256 values, and verifies that the output and business result both say `payment_action: NONE`. Missing or inconsistent proof is recorded as a failed case and makes the CLI exit non-zero.

The JSON report stores per-case `run_id`, input SHA-256, canonical business-result SHA-256, `payment_action`, and the verified real-model evidence metadata: provider, pinned model, `invocation_type=real_llm`, profile digest, prompt digest, response digest, response reference, response-reference kind, and whether the reference is provider-native. It intentionally does not store raw invoice text or the provider's raw response body. Each invoice invocation must have its own run ID and digest set; the 24-case report therefore preserves 24 independently traceable invocations.

The report and receipt are written even when a case mismatches. The CLI returns exit code `1` when any invoice mismatches or fails to parse, so PowerShell/CI cannot silently treat an incorrect read as a successful run. Keep both JSON outputs with the run evidence; do not share the original invoice text.

## 4. Evidence required for T3 acceptance

A real Windows execution is **not** proven by the instructions or the synthetic sample. To accept T3, retain:

1. the real PowerShell-generated `powershell-run-receipt.json`;
2. the corresponding `invoice-spike-report.json`;
3. the source Git SHA recorded in the receipt;
4. case-file SHA-256 and report SHA-256;
5. the provider/model recorded as `ollama / qwen3.5:4b`;
6. the observed PowerShell process exit code and the counts read correctly / incorrect or failed.

Do not insert a receipt into this repository until the run actually happens. Until then, Windows execution remains `UNVERIFIED`.

## 5. Storage and pilot boundary

The current paid-order path persists task text in existing order/outbox fields; those fields are not an encrypted document store. Use the standalone spike for genuine invoices first. Do not submit sensitive pilot invoices through the persistent paid-order worker until invoice-text storage, access, retention, and deletion controls are explicitly approved.

Human Gate, approval identity checks, and payment controls remain unchanged. The spike performs no payment, no report delivery, and no customer-facing action.


## 6. Stack and verification coordinates — 2026-12-10

This PR is stacked directly on the current B5 implementation branch:

- Parent PR: [#375](https://github.com/krzysztofcieciwa07-ship-it/OLA/pull/375)
- Parent branch: `feature/b5-paid-invoice-e2e-20261207`
- Parent exact source at this stack refresh: `3f22e6dd50c8e835d116599048fe19c9f130f2a7`
- T3 branch: `feature/t3-windows-invoice-spike-20261209`

The previous T3 base commit `3c25cc4f023fd0e95eef0d71ece55bb0999d02eb` is an ancestor of the refreshed parent. The PR base now points to the current B5 branch; the four-file T3 diff remains limited to the invoice spike script, its tests, the synthetic example and this document.

The refreshed base does not prove a Windows run. The owner-generated PowerShell receipt and report remain required for T3 acceptance. Any later change to the B5 parent head requires another T3 stack refresh and exact-head CI run.

## 7. T4 stack and evidence boundary — 2026-12-10

T4 is stacked on the refreshed T3 branch:

- Parent PR: [#383](https://github.com/krzysztofcieciwa07-ship-it/OLA/pull/383)
- Parent branch: `feature/t3-windows-invoice-spike-20261209`
- Parent exact source at this stack refresh: `8c583ba2086bf13364e3d51ace78357c95f2f999`
- T4 branch: `feature/t4-invoice-model-evidence-20261209`

The previous T3 head `ecc4f91f9bdbb5765ce1bffbe60eaa9254975839` is an ancestor of the refreshed parent. The refreshed T3 change adds only stack documentation; T4's model-evidence implementation remains unchanged. This stack refresh does not establish a Windows execution or a real-invoice batch run.

T4 acceptance still requires owner-generated evidence from one real invoice and then 24 real invoices using the pinned `ollama / qwen3.5:4b` profile, with exact source SHA, case/report/receipt hashes, and zero incorrect or failed cases. Synthetic fixtures and CI tests do not satisfy that requirement.
