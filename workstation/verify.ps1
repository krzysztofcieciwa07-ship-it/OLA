param(
  [string]$EvidenceDir
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not $EvidenceDir) {
  $latest = Get-ChildItem -Path $Root -Directory -Filter "workstation-evidence-*" |
    Where-Object { Test-Path (Join-Path $_.FullName "MANIFEST.json") } |
    Sort-Object LastWriteTimeUtc -Descending |
    Select-Object -First 1
  if (-not $latest) {
    Write-Host "[BLOCKED] No workstation evidence manifest exists."
    exit 1
  }
  $EvidenceDir = $latest.FullName
} elseif (-not [System.IO.Path]::IsPathRooted($EvidenceDir)) {
  $EvidenceDir = Join-Path $Root $EvidenceDir
}

$manifestPath = Join-Path $EvidenceDir "MANIFEST.json"
if (-not (Test-Path $manifestPath)) {
  Write-Host "[BLOCKED] Evidence manifest not found at $EvidenceDir"
  exit 1
}

$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
if ($manifest.final_status -ne "READY") {
  Write-Host "[BLOCKED] Workstation status is $($manifest.final_status)"
  exit 2
}

foreach ($gate in @("prerequisites","source_pin","image_build","pytest","runtime_health","runtime_readiness","agent_runtime","independent_verify","append_only_tamper")) {
  if ($manifest.gates.$gate -ne "VERIFIED") {
    Write-Host "[BLOCKED] Gate $gate is not VERIFIED"
    exit 3
  }
}

Write-Host "[VERIFIED] OLA Workstation verification evidence is complete."
Write-Host "Source commit: $($manifest.source_commit)"
Write-Host "Evidence directory: $EvidenceDir"
