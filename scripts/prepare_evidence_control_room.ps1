[CmdletBinding()]
param(
    [switch]$ValidateOnly,
    [switch]$Run,
    [ValidateRange(1, 5)]
    [int]$AcceptanceRuns = 1,
    [string]$CommitSha = "b3221a3e2da00daeb6d22a4c88f9202d9e7585bb"
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$workRoot = Split-Path -Parent $repoRoot
$sourceModels = "D:\OLA\Models"
$modelStore = Join-Path $workRoot "model-store"
$artifacts = Join-Path $workRoot "artifacts"
$compose = Join-Path $repoRoot "deploy\evidence-control-room\compose.yaml"
$project = "ola-ecr-test"

if (-not $ValidateOnly -and -not $Run) {
    throw "Select -ValidateOnly or -Run."
}
if ($CommitSha -notmatch "^[0-9a-f]{40}$") {
    throw "CommitSha must be a full lowercase Git commit SHA."
}
if (-not (Test-Path $compose -PathType Leaf)) {
    throw "Isolated Compose file is missing."
}
if (-not (Test-Path $sourceModels -PathType Container)) {
    throw "Local Ollama model store is unavailable."
}

$baseCommit = "b3221a3e2da00daeb6d22a4c88f9202d9e7585bb"
$baseImage = "ola-dios:b3221a3e2da00daeb6d22a4c88f9202d9e7585bb"
$baseLabelsJson = & docker image inspect $baseImage --format '{{json .Config.Labels}}'
if ($LASTEXITCODE -ne 0) {
    throw "The reviewed local OLA base image is unavailable."
}
$baseLabels = $baseLabelsJson | ConvertFrom-Json
$baseRevision = $baseLabels.'org.opencontainers.image.revision'
if ($LASTEXITCODE -ne 0 -or $baseRevision.Trim() -ne $baseCommit) {
    throw "The local base image revision does not match the reviewed OLA source commit."
}

function Copy-VerifiedBlob {
    param([string]$Digest)
    if ($Digest -notmatch "^sha256:([0-9a-f]{64})$") {
        throw "Unexpected model blob digest format."
    }
    $hex = $Matches[1]
    $source = Join-Path (Join-Path $sourceModels "blobs") ("sha256-" + $hex)
    $target = Join-Path (Join-Path $modelStore "blobs") ("sha256-" + $hex)
    if (-not (Test-Path $source -PathType Leaf)) {
        throw "A referenced local model blob is missing."
    }
    $sourceHash = (Get-FileHash -Path $source -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sourceHash -ne $hex) {
        throw "A source model blob does not match its SHA-256 name."
    }
    if (Test-Path $target -PathType Leaf) {
        $targetHash = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($targetHash -ne $hex) {
            throw "An existing copied model blob failed SHA-256 verification."
        }
    }
    else {
        Copy-Item -LiteralPath $source -Destination $target
        $targetHash = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($targetHash -ne $hex) {
            throw "Copied model blob failed SHA-256 verification."
        }
    }
}

function Copy-VerifiedManifest {
    param(
        [string]$RelativeSource,
        [string]$RelativeDestination
    )
    $source = Join-Path $sourceModels $RelativeSource
    if (-not (Test-Path $source -PathType Leaf)) {
        throw "Required qwen2.5 manifest is missing."
    }
    $manifest = Get-Content -LiteralPath $source -Raw | ConvertFrom-Json
    $digests = @()
    if ($manifest.config.digest) {
        $digests += [string]$manifest.config.digest
    }
    foreach ($layer in $manifest.layers) {
        $digests += [string]$layer.digest
    }
    foreach ($digest in ($digests | Sort-Object -Unique)) {
        Copy-VerifiedBlob -Digest $digest
    }

    $destination = Join-Path $modelStore $RelativeDestination
    $parent = Split-Path -Parent $destination
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    if (Test-Path $destination -PathType Leaf) {
        $sourceHash = (Get-FileHash -Path $source -Algorithm SHA256).Hash
        $destinationHash = (Get-FileHash -Path $destination -Algorithm SHA256).Hash
        if ($sourceHash -ne $destinationHash) {
            throw "An existing copied model manifest differs from the source."
        }
    }
    else {
        Copy-Item -LiteralPath $source -Destination $destination
    }
}

New-Item -ItemType Directory -Force -Path $modelStore,(Join-Path $modelStore "blobs"),$artifacts | Out-Null
Copy-VerifiedManifest -RelativeSource "manifests-v2\ollama.com\library\qwen2.5\0.5b-instruct" -RelativeDestination "manifests-v2\ollama.com\library\qwen2.5\0.5b-instruct"
Copy-VerifiedManifest -RelativeSource "manifests\registry.ollama.ai\library\qwen2.5\0.5b-instruct" -RelativeDestination "manifests\registry.ollama.ai\library\qwen2.5\0.5b-instruct"

$verifiedBlobCount = (Get-ChildItem (Join-Path $modelStore "blobs") -File).Count
if ($verifiedBlobCount -lt 4) {
    throw "The isolated model store is incomplete."
}

$env:ECR_RUNTIME_COMMIT = $CommitSha
$env:ECR_MODEL_STORE = $modelStore
$env:ECR_ARTIFACTS = $artifacts
$env:ECR_WORKSPACE = $repoRoot

$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$pepperBytes = New-Object byte[] 32
$v4Bytes = New-Object byte[] 32
$v5Bytes = New-Object byte[] 32
try {
    $rng.GetBytes($pepperBytes)
    $rng.GetBytes($v4Bytes)
    $rng.GetBytes($v5Bytes)

    $env:OLA_API_KEY_PEPPER = [BitConverter]::ToString($pepperBytes).Replace("-", "").ToLowerInvariant()
    $env:OLA_EVIDENCE_V4_ACTIVE_KEY_ID = "ecr-v4-" + [Guid]::NewGuid().ToString("N")
    $env:OLA_EVIDENCE_V5_ACTIVE_KEY_ID = "ecr-v5-" + [Guid]::NewGuid().ToString("N")
    $v4Ring = @{}
    $v5Ring = @{}
    $v4Ring[$env:OLA_EVIDENCE_V4_ACTIVE_KEY_ID] = [Convert]::ToBase64String($v4Bytes)
    $v5Ring[$env:OLA_EVIDENCE_V5_ACTIVE_KEY_ID] = [Convert]::ToBase64String($v5Bytes)
    $env:OLA_EVIDENCE_V4_KEYRING_JSON = ConvertTo-Json -InputObject $v4Ring -Compress
    $env:OLA_EVIDENCE_V5_KEYRING_JSON = ConvertTo-Json -InputObject $v5Ring -Compress

    Push-Location $repoRoot
    try {
        & docker compose -p $project -f $compose config --quiet
        if ($LASTEXITCODE -ne 0) {
            throw "Isolated Compose configuration validation failed."
        }

        if ($ValidateOnly) {
            [pscustomobject]@{
                status = "VALIDATED"
                commit = $CommitSha
                model = "qwen2.5:0.5b-instruct"
                verified_model_blobs = $verifiedBlobCount
                model_store = $modelStore
                compose = "VALID"
                secrets_persisted = $false
            } | ConvertTo-Json -Depth 4
            return
        }

        $started = $false
        try {
            & docker compose -p $project -f $compose up -d --build --quiet-build
            if ($LASTEXITCODE -ne 0) {
                throw "Isolated Docker Compose startup or build failed."
            }
            $started = $true

            $routeGuardId = & docker compose -p $project -f $compose ps -a -q publisher-route-guard
            if ($LASTEXITCODE -ne 0 -or -not $routeGuardId) {
                throw "Publisher route-guard container was not created."
            }
            $routeGuardStatus = & docker inspect $routeGuardId --format "{{.State.Status}}"
            $routeGuardExit = & docker inspect $routeGuardId --format "{{.State.ExitCode}}"
            $routeGuardLog = & docker logs $routeGuardId 2>&1
            $routeGuardLogText = $routeGuardLog -join " "
Write-Output ("ROUTE_GUARD_STATUS=" + $routeGuardStatus.Trim())
Write-Output ("ROUTE_GUARD_EXIT=" + $routeGuardExit.Trim())
Write-Output ("ROUTE_GUARD_LOG=" + (($routeGuardLog -join " | ").Trim()))
            if ($LASTEXITCODE -ne 0 -or $routeGuardStatus.Trim() -ne "exited" -or $routeGuardExit.Trim() -ne "0" -or ($routeGuardLogText -notmatch "DEFAULT_ROUTE_REMOVAL_VERIFIED")) {
                throw "Publisher route-guard did not complete successfully."
            }

            $publisherRoutes = & docker compose -p $project -f $compose exec -T publisher-netns /sbin/ip route show
            $publisherDefaultRoutes = & docker compose -p $project -f $compose exec -T publisher-netns /sbin/ip route show default
            if ($LASTEXITCODE -ne 0 -or ($publisherDefaultRoutes -match "(?m)^default")) {
                throw "Publisher network namespace still has a default route."
            }
            $appRoutes = & docker compose -p $project -f $compose exec -T ola-test /sbin/ip route show
            $appDefaultRoutes = & docker compose -p $project -f $compose exec -T ola-test /sbin/ip route show default
            if ($LASTEXITCODE -ne 0 -or ($appDefaultRoutes -match "(?m)^default")) {
                throw "Application/model network unexpectedly has a default route."
            }

            $egressProbe = "/opt/ola-ecr/check_ecr_egress.py"
            $publisherEgress = & docker compose -p $project -f $compose exec -T publisher-netns /opt/venv/bin/python $egressProbe
            if ($LASTEXITCODE -ne 0 -or (($publisherEgress -join " ") -notmatch "EGRESS_BLOCKED")) {
                throw "Publisher namespace can still reach a public IP; refusing live preflight."
            }
            $appEgress = & docker compose -p $project -f $compose exec -T ola-test /opt/venv/bin/python $egressProbe
            if ($LASTEXITCODE -ne 0 -or (($appEgress -join " ") -notmatch "EGRESS_BLOCKED")) {
                throw "Application/model namespace can still reach a public IP; refusing live preflight."
            }

            $networkProof = [ordered]@{
                schema = "ola.ecr.network-isolation/v1"
                observed_at_utc = [DateTime]::UtcNow.ToString("o")
                route_guard_status = $routeGuardStatus.Trim()
                route_guard_exit_code = [int]$routeGuardExit.Trim()
                publisher_default_route_present = $false
                app_default_route_present = $false
                publisher_public_egress = "BLOCKED"
                app_public_egress = "BLOCKED"
                tested_destination = "1.1.1.1:443"
                host_listener = "127.0.0.1:18081"
            }
            $networkProofPath = Join-Path $artifacts ("network-proof-" + [Guid]::NewGuid().ToString("N") + ".json")
            [IO.File]::WriteAllText($networkProofPath, ($networkProof | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))

            $ready = $false
            for ($attempt = 0; $attempt -lt 90; $attempt++) {
                try {
                    $health = Invoke-RestMethod -Uri "http://127.0.0.1:18081/health" -TimeoutSec 3
                    $readiness = Invoke-RestMethod -Uri "http://127.0.0.1:18081/readyz" -TimeoutSec 3
                    if ($health.status -eq "ok" -and
                        $readiness.core_status -eq "READY" -and
                        $readiness.system_acceptance -eq "NOT_VERIFIED" -and
                        $readiness.source_commit -eq $CommitSha) {
                        $ready = $true
                        break
                    }
                }
                catch {
                    # Startup may take time; the next bounded probe will retry.
                }
                Start-Sleep -Seconds 2
            }
            if (-not $ready) {
                throw "Isolated runtime failed its source-bound readiness probe."
            }

            $runRecords = @()
            $runKind = if ($AcceptanceRuns -gt 1) { "acceptance" } else { "preflight" }
            for ($runNumber = 1; $runNumber -le $AcceptanceRuns; $runNumber++) {
                Write-Output ("RUN_ATTEMPT=" + $runNumber + "/" + $AcceptanceRuns)
                $smoke = & docker compose -p $project -f $compose exec -T -e ("ECR_RUN_KIND=" + $runKind) -e ("ECR_RUN_INDEX=" + $runNumber) --workdir /workspace ola-test python scripts/evidence_control_room_smoke.py 2>&1
                $smokeExit = $LASTEXITCODE
                foreach ($line in $smoke) {
                    Write-Output $line
                }

                $summaryLine = $smoke | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^\s*\{.*\}\s*$' } | Select-Object -Last 1
                $runSummary = $null
                if ($summaryLine) {
                    try {
                        $runSummary = $summaryLine | ConvertFrom-Json
                    }
                    catch {
                        $runSummary = $null
                    }
                }

                $runStatus = "BLOCKED"
                $runChecksPass = (
                    $runSummary -and
                    $runSummary.status -eq "PASS" -and
                    $runSummary.run_id -and
                    $runSummary.result -eq "391" -and
                    $runSummary.provider -eq "ollama" -and
                    $runSummary.model -eq "qwen2.5:0.5b-instruct" -and
                    $runSummary.llm_invocations -eq 6 -and
                    $runSummary.response_id_count -eq 6 -and
                    $runSummary.nina -eq "VERIFIED" -and
                    $runSummary.igor -eq "VERIFIED" -and
                    $runSummary.replay -eq "VERIFIED" -and
                    $runSummary.independent_chain -eq "VERIFIED" -and
                    $runSummary.evidence_count -ge 1 -and
                    $runSummary.human_gate -eq "REVIEW" -and
                    $runSummary.execution_allowed -eq "REVIEW" -and
                    $runSummary.external_actions -eq "NOT_AUTHORIZED"
                )
                if ($smokeExit -eq 0 -and $runChecksPass) {
                    $runStatus = "PASS"
                }
                $runError = $null
                if ($runStatus -ne "PASS") {
                    if ($runSummary -and $runSummary.error) {
                        $runError = [string]$runSummary.error
                    }
                    elseif ($runSummary -and $runSummary.error_type) {
                        $runError = [string]$runSummary.error_type
                    }
                    else {
                        $runError = "No successful machine-readable run receipt returned."
                    }
                }

                $recordRunId = $null
                $recordResult = $null
                $recordProvider = $null
                $recordModel = $null
                $recordInvocations = $null
                $recordResponseIds = $null
                $recordNina = $null
                $recordIgor = $null
                $recordReplay = $null
                $recordHumanGate = $null
                $recordExecutionAllowed = $null
                $recordExternalActions = $null
                $recordEvidenceCount = $null
                $recordChain = $null
                $recordArtifact = $null
                if ($runSummary) {
                    $recordRunId = $runSummary.run_id
                    $recordResult = $runSummary.result
                    $recordProvider = $runSummary.provider
                    $recordModel = $runSummary.model
                    $recordInvocations = $runSummary.llm_invocations
                    $recordResponseIds = $runSummary.response_id_count
                    $recordNina = $runSummary.nina
                    $recordIgor = $runSummary.igor
                    $recordReplay = $runSummary.replay
                    $recordHumanGate = $runSummary.human_gate
                    $recordExecutionAllowed = $runSummary.execution_allowed
                    $recordExternalActions = $runSummary.external_actions
                    $recordEvidenceCount = $runSummary.evidence_count
                    $recordChain = $runSummary.independent_chain
                    $recordArtifact = $runSummary.artifact
                }
                $runRecords += [pscustomobject]@{
                    run_index = $runNumber
                    status = $runStatus
                    run_id = $recordRunId
                    result = $recordResult
                    provider = $recordProvider
                    model = $recordModel
                    llm_invocations = $recordInvocations
                    response_id_count = $recordResponseIds
                    nina = $recordNina
                    igor = $recordIgor
                    replay = $recordReplay
                    human_gate = $recordHumanGate
                    execution_allowed = $recordExecutionAllowed
                    external_actions = $recordExternalActions
                    evidence_count = $recordEvidenceCount
                    independent_chain = $recordChain
                    artifact = $recordArtifact
                    process_exit_code = $smokeExit
                    error = $runError
                }
            }

            $passCount = @($runRecords | Where-Object { $_.status -eq "PASS" }).Count
            $runIds = @($runRecords | ForEach-Object { $_.run_id } | Where-Object { $_ })
            $uniqueRunIds = (
                $runIds.Count -eq $AcceptanceRuns -and
                @($runIds | Select-Object -Unique).Count -eq $AcceptanceRuns
            )
            $allRunsPass = (
                $runRecords.Count -eq $AcceptanceRuns -and
                $passCount -eq $AcceptanceRuns -and
                $uniqueRunIds
            )
            $acceptanceStatus = if ($allRunsPass) { "PASS" } else { "NO_GO" }
            $acceptanceSummary = [ordered]@{
                schema = "ola.ecr.acceptance-summary/v1"
                status = $acceptanceStatus
                observed_at_utc = [DateTime]::UtcNow.ToString("o")
                source_commit = $CommitSha
                provider = "ollama"
                model = "qwen2.5:0.5b-instruct"
                required_runs = $AcceptanceRuns
                attempted_runs = $runRecords.Count
                pass_count = $passCount
                unique_run_ids = $uniqueRunIds
                network_proof_file = $networkProofPath
                external_actions = "NOT_AUTHORIZED"
                human_gate = "REVIEW/BLOCK"
                runs = $runRecords
            }
            $acceptanceSummaryPath = Join-Path $artifacts ("acceptance-summary-" + [Guid]::NewGuid().ToString("N") + ".json")
            [IO.File]::WriteAllText(
                $acceptanceSummaryPath,
                ($acceptanceSummary | ConvertTo-Json -Depth 8),
                [Text.UTF8Encoding]::new($false)
            )
            Write-Output ("ACCEPTANCE_SUMMARY_PATH=" + $acceptanceSummaryPath)
            Write-Output ("ACCEPTANCE_STATUS=" + $acceptanceStatus)
            Write-Output ("ACCEPTANCE_RUNS=" + $passCount + "/" + $AcceptanceRuns)
            if (-not $allRunsPass) {
                throw "Fresh-run acceptance did not pass; the NO_GO summary preserves every attempted run."
            }
        }
        finally {
            & docker compose -p $project -f $compose down --volumes --remove-orphans
            if ($LASTEXITCODE -ne 0) {
                throw "Isolated Compose cleanup could not be verified."
            }
        }
        $finalStatus = if ($AcceptanceRuns -gt 1) { "ACCEPTANCE_PASS" } else { "PREFLIGHT_PASS" }
        [pscustomobject]@{
            status = $finalStatus
            commit = $CommitSha
            model = "qwen2.5:0.5b-instruct"
            requested_runs = $AcceptanceRuns
            passed_runs = $passCount
            acceptance_summary = $acceptanceSummaryPath
            verified_model_blobs = $verifiedBlobCount
            compose_cleanup = "VERIFIED"
            secrets_persisted = $false
        } | ConvertTo-Json -Depth 4
    }
    finally {
        Pop-Location
        Remove-Item Env:ECR_RUNTIME_COMMIT,Env:ECR_MODEL_STORE,Env:ECR_ARTIFACTS,Env:ECR_WORKSPACE,Env:OLA_API_KEY_PEPPER,Env:OLA_EVIDENCE_V4_KEYRING_JSON,Env:OLA_EVIDENCE_V4_ACTIVE_KEY_ID,Env:OLA_EVIDENCE_V5_KEYRING_JSON,Env:OLA_EVIDENCE_V5_ACTIVE_KEY_ID -ErrorAction SilentlyContinue
        [Array]::Clear($pepperBytes, 0, $pepperBytes.Length)
        [Array]::Clear($v4Bytes, 0, $v4Bytes.Length)
        [Array]::Clear($v5Bytes, 0, $v5Bytes.Length)
        $v4Ring.Clear()
        $v5Ring.Clear()
        $v4Encoded = $null
        $v5Encoded = $null
    }
}
finally {
    if ($rng) {
        $rng.Dispose()
    }
}