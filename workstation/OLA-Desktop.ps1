param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "krzysztofcieciwa07-ship-it/OLA"
$ExpectedAuthors = @("krzys167-crypto", "krzysztofcieciwa07-ship-it")
$Model = "qwen2.5:0.5b-instruct"
$Port = 8000
$DataRoot = Join-Path $env:LOCALAPPDATA "OLA-di-OS"
$ProgramRoot = Join-Path $env:LOCALAPPDATA "Programs\OLA-di-OS"
$InstalledExe = Join-Path $ProgramRoot "OLA-Desktop.exe"
$SecretsPath = Join-Path $DataRoot "secrets.dpapi.json"
$SourceShaPath = Join-Path $DataRoot "source.sha"
$LauncherLogPath = Join-Path $DataRoot "launcher.log"
$DesktopFolder = [Environment]::GetFolderPath("Desktop")
$DesktopShortcut = Join-Path $DesktopFolder "OLA di-OS.lnk"
$StopShortcut = Join-Path $DesktopFolder "OLA di-OS - Zatrzymaj.lnk"
$Action = if ($env:OLA_DESKTOP_ACTION) { $env:OLA_DESKTOP_ACTION } else { "--open" }

function Write-Status([string]$Message) {
    $line = "[OLA] $Message"
    Write-Output $line
    try {
        $timestamp = [DateTime]::UtcNow.ToString("o")
        Add-Content -LiteralPath $LauncherLogPath -Value "$timestamp $line" -Encoding UTF8
    } catch {
        Write-Output "[WARN] Could not persist launcher log."
    }
}

function New-RandomHex([int]$ByteCount = 32) {
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

function New-RandomBase64([int]$ByteCount = 32) {
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes)
}

function Protect-LocalValue([string]$Value) {
    $secure = ConvertTo-SecureString -String $Value -AsPlainText -Force
    return ConvertFrom-SecureString -SecureString $secure
}

function Unprotect-LocalValue([string]$CipherText) {
    $secure = ConvertTo-SecureString -String $CipherText
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        $secure.Dispose()
    }
}

function Get-LocalSecrets {
    if (Test-Path $SecretsPath) {
        $record = Get-Content -Path $SecretsPath -Raw | ConvertFrom-Json
        if ($record.schema -ne "ola-desktop-secrets/v1" -or
            -not $record.api_key_protected -or
            -not $record.pepper_protected -or
            -not $record.v4_key_b64_protected -or
            -not $record.v5_key_b64_protected -or
            -not $record.tenant_id) {
            throw "Local OLA secret record is malformed; refusing to replace it automatically."
        }
        return @{
            ApiKey = Unprotect-LocalValue $record.api_key_protected
            Pepper = Unprotect-LocalValue $record.pepper_protected
            V4KeyB64 = Unprotect-LocalValue $record.v4_key_b64_protected
            V5KeyB64 = Unprotect-LocalValue $record.v5_key_b64_protected
            SourceTreeDigest = if ($record.source_tree_digest_protected) { Unprotect-LocalValue $record.source_tree_digest_protected } else { "" }
            SourceTreeSha = if ($record.source_tree_sha_protected) { Unprotect-LocalValue $record.source_tree_sha_protected } else { "" }
            TenantId = [string]$record.tenant_id
        }
    }

    $apiKey = New-RandomHex 32
    $pepper = New-RandomHex 32
    $v4KeyB64 = New-RandomBase64 32
    $v5KeyB64 = New-RandomBase64 32
    $tenantId = [guid]::NewGuid().ToString()
    $record = [ordered]@{
        schema = "ola-desktop-secrets/v1"
        api_key_protected = Protect-LocalValue $apiKey
        pepper_protected = Protect-LocalValue $pepper
        v4_key_b64_protected = Protect-LocalValue $v4KeyB64
        v5_key_b64_protected = Protect-LocalValue $v5KeyB64
        tenant_id = $tenantId
    }
    New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null
    $record | ConvertTo-Json -Depth 4 | Set-Content -Path $SecretsPath -Encoding UTF8
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $grant = $identity + ":(F)"
    & icacls.exe $SecretsPath /inheritance:r /grant:r $grant | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force $SecretsPath -ErrorAction SilentlyContinue
        throw "Could not restrict permissions on the local DPAPI secret file."
    }
    Write-Status "Utworzono lokalną tożsamość API; sekret jest chroniony przez DPAPI."
    return @{
        ApiKey = $apiKey
        Pepper = $pepper
        V4KeyB64 = $v4KeyB64
        V5KeyB64 = $v5KeyB64
        SourceTreeDigest = ""
        SourceTreeSha = ""
        TenantId = $tenantId
    }
}

function Ensure-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        $candidate = Join-Path $env:ProgramFiles "Docker\Docker\resources\bin\docker.exe"
        if (Test-Path $candidate) {
            $env:PATH = (Split-Path $candidate) + [IO.Path]::PathSeparator + $env:PATH
        } else {
            throw "Docker CLI is not installed. Install Docker Desktop, then start OLA again."
        }
    }

    $desktopExe = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
    $ready = $false
    for ($i = 0; $i -lt 3; $i++) {
        & docker info --format "{{.ServerVersion}}" *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        if ($i -eq 0 -and (Test-Path $desktopExe)) {
            Write-Status "Uruchamiam Docker Desktop..."
            Start-Process -FilePath $desktopExe | Out-Null
        }
        Start-Sleep -Seconds 5
    }
    if (-not $ready) {
        for ($i = 0; $i -lt 36; $i++) {
            & docker info --format "{{.ServerVersion}}" *> $null
            if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            Start-Sleep -Seconds 5
        }
    }
    if (-not $ready) {
        throw "Docker Desktop is installed but its engine did not become ready."
    }

    & docker compose version *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose v2 is required. Update Docker Desktop and retry."
    }

    $engineOsOutput = & docker info --format "{{.OSType}}" 2>&1
    if ($LASTEXITCODE -ne 0 -or (($engineOsOutput -join "").Trim() -ne "linux")) {
        throw "Docker Desktop must be switched to Linux containers. OLA and Ollama use Linux images."
    }
    Write-Status "Docker Engine (Linux containers) i Compose są dostępne."
}

function Get-SourceTreeDigest([string]$SourceRoot) {
    $builder = New-Object System.Text.StringBuilder
    $files = Get-ChildItem -Path $SourceRoot -File -Recurse -Force |
        Sort-Object { $_.FullName.Substring($SourceRoot.Length).ToLowerInvariant() }
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($SourceRoot.Length).TrimStart('\', '/').Replace('\', '/')
        $fileHash = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        [void]$builder.Append($relative).Append('|').Append($fileHash).Append([char]10)
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($builder.ToString())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash($bytes)
    } finally {
        $sha.Dispose()
    }
    return ([BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
}

function Save-SourceTreeDigest([string]$Digest, [string]$CommitSha) {
    $record = Get-Content -Path $SecretsPath -Raw | ConvertFrom-Json
    $record | Add-Member -NotePropertyName source_tree_digest_protected -NotePropertyValue (Protect-LocalValue $Digest) -Force
    $record | Add-Member -NotePropertyName source_tree_sha_protected -NotePropertyValue (Protect-LocalValue $CommitSha) -Force
    $record | ConvertTo-Json -Depth 4 | Set-Content -Path $SecretsPath -Encoding UTF8
    $script:Secrets.SourceTreeDigest = $Digest
    $script:Secrets.SourceTreeSha = $CommitSha
}

function Get-GitBlobSha1([string]$FilePath) {
    $fileBytes = [System.IO.File]::ReadAllBytes($FilePath)
    $header = [System.Text.Encoding]::ASCII.GetBytes("blob " + $fileBytes.Length)
    $objectBytes = New-Object byte[] ($header.Length + 1 + $fileBytes.Length)
    [Array]::Copy($header, 0, $objectBytes, 0, $header.Length)
    $objectBytes[$header.Length] = 0
    [Array]::Copy($fileBytes, 0, $objectBytes, $header.Length + 1, $fileBytes.Length)
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        $digest = $sha1.ComputeHash($objectBytes)
    } finally {
        $sha1.Dispose()
    }
    return ([BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
}

function Assert-SourceMatchesGitTree([string]$SourceRoot, [string]$TreeSha, [hashtable]$Headers) {
    $treeUrl = "https://api.github.com/repos/$Repo/git/trees/$TreeSha?recursive=1"
    $treeResponse = Invoke-RestMethod -Uri $treeUrl -Headers $Headers -TimeoutSec 60
    if ($treeResponse.truncated -eq $true) {
        throw "GitHub returned a truncated source tree; refusing an incomplete source verification."
    }

    $expected = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
    foreach ($entry in $treeResponse.tree) {
        if ($entry.type -eq "blob") {
            $expected.Add([string]$entry.path, [string]$entry.sha)
        }
    }

    $localFiles = Get-ChildItem -Path $SourceRoot -File -Recurse -Force
    foreach ($file in $localFiles) {
        $relative = $file.FullName.Substring($SourceRoot.Length).TrimStart('\', '/').Replace('\', '/')
        if (-not $expected.ContainsKey($relative)) {
            throw "Downloaded source contains a file not present in the signed Git tree: $relative"
        }
        $actualBlobSha = Get-GitBlobSha1 $file.FullName
        if ($actualBlobSha -ne $expected[$relative]) {
            throw "Downloaded source file does not match the signed Git blob: $relative"
        }
        [void]$expected.Remove($relative)
    }

    if ($expected.Count -gt 0) {
        $missing = $expected.Keys | Select-Object -First 1
        throw "Downloaded source is missing a signed Git blob: $missing"
    }
    Write-Status "SHA-1 Git bloby wszystkich plików są zgodne z podpisanym drzewem $TreeSha."
}

function Get-VerifiedSource {
    $releaseSha = [string]$env:OLA_LAUNCHER_RELEASE_SHA
    if ($releaseSha -notmatch '^[0-9a-f]{40}$') {
        throw "The launcher does not contain a valid release source SHA."
    }

    $headers = @{
        Accept = "application/vnd.github+json"
        "X-GitHub-Api-Version" = "2022-11-28"
        "User-Agent" = "OLA-di-OS-Desktop"
    }
    $metadataUrl = "https://api.github.com/repos/$Repo/commits/$releaseSha"
    Write-Status "Weryfikuję podpis źródła OLA dla wydania $releaseSha..."
    $metadata = Invoke-RestMethod -Uri $metadataUrl -Headers $headers -TimeoutSec 30
    $sha = [string]$metadata.sha
    $author = [string]$metadata.author.login
    $verification = $metadata.commit.verification
    if ($sha -ne $releaseSha -or
        $author -notin $ExpectedAuthors -or
        $verification.verified -ne $true -or
        $verification.reason -ne "valid") {
        throw "The embedded OLA release source is not signed and verified by the expected repository author; installation is blocked."
    }

    $savedSha = ""
    if (Test-Path $SourceShaPath) {
        $savedSha = (Get-Content $SourceShaPath -Raw).Trim()
        if ($savedSha -notmatch '^[0-9a-f]{40}$') {
            throw "Saved OLA source pin is malformed; refusing silent recovery."
        }
    }

    $sourceRoot = Join-Path (Join-Path $DataRoot "source") $releaseSha
    if ((Test-Path (Join-Path $sourceRoot "deploy\desktop\compose.yaml")) -and
        $script:Secrets.SourceTreeSha -eq $releaseSha -and
        $script:Secrets.SourceTreeDigest) {
        $currentDigest = Get-SourceTreeDigest $sourceRoot
        if ($currentDigest -ne $script:Secrets.SourceTreeDigest) {
            throw "Cached OLA source tree hash does not match the DPAPI-protected installation manifest."
        }
        Set-Content -Path $SourceShaPath -Value $releaseSha -Encoding ASCII
        if ($savedSha -and $savedSha -ne $releaseSha) {
            $oldRoot = Join-Path (Join-Path $DataRoot "source") $savedSha
            if ((Test-Path $oldRoot) -and $oldRoot -ne $sourceRoot) {
                Remove-Item -Recurse -Force $oldRoot
            }
        }
        Write-Status "Podpis wydania oraz skróty lokalnego drzewa źródeł są poprawne."
        return @{ Sha = $releaseSha; Root = $sourceRoot }
    }

    if (Test-Path $sourceRoot) {
        Remove-Item -Recurse -Force $sourceRoot
    }

    $downloads = Join-Path $DataRoot "downloads"
    $extractRoot = Join-Path $DataRoot ("extract-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $downloads, $extractRoot | Out-Null
    $archivePath = Join-Path $downloads "$releaseSha.zip"
    $archiveUrl = "https://api.github.com/repos/$Repo/zipball/$releaseSha"
    Write-Status "Pobieram dokładny, podpisany commit $releaseSha..."
    Invoke-WebRequest -Uri $archiveUrl -Headers $headers -OutFile $archivePath -UseBasicParsing -TimeoutSec 120
    Expand-Archive -Path $archivePath -DestinationPath $extractRoot -Force
    $top = Get-ChildItem -Path $extractRoot -Directory | Select-Object -First 1
    if (-not $top -or -not (Test-Path (Join-Path $top.FullName "deploy\desktop\compose.yaml"))) {
        throw "Downloaded source archive does not contain the expected OLA desktop Compose contract."
    }
    $sourceParent = Split-Path $sourceRoot
    New-Item -ItemType Directory -Force -Path $sourceParent | Out-Null
    Move-Item -Path $top.FullName -Destination $sourceRoot
    Remove-Item -Recurse -Force $extractRoot
    Assert-SourceMatchesGitTree $sourceRoot ([string]$metadata.commit.tree.sha) $headers
    $treeDigest = Get-SourceTreeDigest $sourceRoot
    Save-SourceTreeDigest $treeDigest $releaseSha
    Set-Content -Path $SourceShaPath -Value $releaseSha -Encoding ASCII

    if ($savedSha -and $savedSha -ne $releaseSha) {
        $oldRoot = Join-Path (Join-Path $DataRoot "source") $savedSha
        if ((Test-Path $oldRoot) -and $oldRoot -ne $sourceRoot) {
            Remove-Item -Recurse -Force $oldRoot
        }
        Write-Status "Zaktualizowano przypięte źródło OLA z $savedSha do $releaseSha."
    } else {
        Write-Status "Zapisano skrót drzewa źródeł i przypięty SHA."
    }
    return @{ Sha = $releaseSha; Root = $sourceRoot }
}
function Invoke-Compose([string[]]$ComposeArgs) {
    $composeFile = Join-Path $script:SourceRoot "deploy\desktop\compose.yaml"
    & docker compose -p "ola-dios" -f $composeFile --project-directory $script:SourceRoot @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose failed (exit $LASTEXITCODE): docker compose $($ComposeArgs -join ' ')"
    }
}

function Ensure-DesktopShortcut {
    New-Item -ItemType Directory -Force -Path $ProgramRoot | Out-Null
    $sourceExe = $env:OLA_LAUNCHER_EXE
    if (-not $sourceExe -or -not (Test-Path $sourceExe)) {
        throw "The OLA desktop executable path was not supplied by its launcher."
    }
    $same = $false
    if (Test-Path $InstalledExe) {
        $same = ((Get-Item $InstalledExe).FullName -eq (Get-Item $sourceExe).FullName)
    }
    if (-not $same) {
        Copy-Item -Path $sourceExe -Destination $InstalledExe -Force
        Write-Status "Zainstalowano OLA-Desktop.exe w profilu bieżącego użytkownika."
    }

    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($DesktopShortcut)
    $shortcut.TargetPath = $InstalledExe
    $shortcut.Arguments = "--open"
    $shortcut.WorkingDirectory = $ProgramRoot
    $shortcut.Description = "Uruchom lokalne OLA di-OS"
    $shortcut.IconLocation = "$InstalledExe,0"
    $shortcut.Save()

    $stop = $shell.CreateShortcut($StopShortcut)
    $stop.TargetPath = $InstalledExe
    $stop.Arguments = "--stop"
    $stop.WorkingDirectory = $ProgramRoot
    $stop.Description = "Zatrzymaj OLA di-OS bez usuwania danych"
    $stop.IconLocation = "$InstalledExe,0"
    $stop.Save()
}

function Open-Ola {
    $url = "http://127.0.0.1:$Port/#api_key=$($script:Secrets.ApiKey)"
    $programFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    $browserCandidates = @(
        (Join-Path $programFilesX86 "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $programFilesX86 "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe")
    )
    foreach ($browser in $browserCandidates) {
        if ($browser -and (Test-Path $browser)) {
            Start-Process -FilePath $browser -ArgumentList @("--app=$url", "--no-first-run") | Out-Null
            return
        }
    }
    Start-Process -FilePath $url | Out-Null
}

try {
    New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null
    if ((Test-Path $LauncherLogPath) -and (Get-Item $LauncherLogPath).Length -gt 1048576) {
        $backupLog = "$LauncherLogPath.1"
        Remove-Item -LiteralPath $backupLog -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $LauncherLogPath -Destination $backupLog -Force
    }

    if ($Action -eq "--stop") {
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            Write-Status "Docker nie jest uruchomiony; kontenery OLA są już zatrzymane."
            exit 0
        }
        & docker info --format "{{.ServerVersion}}" *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Status "Docker Engine nie działa; kontenery OLA są już zatrzymane."
            exit 0
        }
        $runningContainers = @(& docker ps --format "{{.Names}}" 2>$null)
        if ($LASTEXITCODE -ne 0) {
            throw "Docker could not list running containers while stopping OLA."
        }
        $containersToStop = @($runningContainers | Where-Object { $_ -in @("ola-app", "ola-ollama") })
        if ($containersToStop.Count -gt 0) {
            & docker stop @containersToStop *> $null
            if ($LASTEXITCODE -ne 0) {
                throw "Docker could not stop the OLA containers."
            }
        }
        Write-Status "OLA i Ollama są zatrzymane. Dane oraz modele pozostają zachowane."
        exit 0
    }

    Ensure-Docker
    $script:Secrets = Get-LocalSecrets
    $source = Get-VerifiedSource
    $script:SourceRoot = $source.Root
    Ensure-DesktopShortcut
    $env:OLA_SOURCE_SHA = $source.Sha
    $env:OLA_API_KEY_PEPPER = $script:Secrets.Pepper
    $env:OLA_EVIDENCE_V4_KEYRING_JSON = (@{ "local-v4" = $script:Secrets.V4KeyB64 } | ConvertTo-Json -Compress)
    $env:OLA_EVIDENCE_V5_KEYRING_JSON = (@{ "local-v5" = $script:Secrets.V5KeyB64 } | ConvertTo-Json -Compress)

    Write-Status "Buduję/uruchamiam OLA i lokalny model $Model..."
    Invoke-Compose @("up", "-d", "--build")

    $modelList = & docker exec ola-ollama ollama list 2>&1
    $modelListExitCode = $LASTEXITCODE
    $hasModel = @($modelList | Where-Object { $_ -match [regex]::Escape($Model) }).Count -gt 0
    if ($modelListExitCode -ne 0 -or -not $hasModel) {
        Write-Status "Pobieram lokalny model $Model (pierwsze uruchomienie może potrwać dłużej)..."
        & docker exec ola-ollama ollama pull $Model
        if ($LASTEXITCODE -ne 0) { throw "Ollama could not download the pinned local model $Model." }
    }

    $ready = $false
    $readyDeadline = (Get-Date).AddMinutes(6)
while ((Get-Date) -lt $readyDeadline) {
        try {
            $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/readyz" -TimeoutSec 4
            if ($health.core_status -eq "READY" -and
                $health.source_commit -eq $source.Sha -and
                @($health.failed_checks).Count -eq 0) {
                $ready = $true
                break
            }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        throw "OLA /readyz did not confirm READY for exact source SHA $($source.Sha)."
    }
    Write-Status "Backend OLA zgłasza READY dla commita $($source.Sha)."

    $env:OLA_BOOTSTRAP_TENANT_ID = $script:Secrets.TenantId
    $env:OLA_BOOTSTRAP_API_KEY = $script:Secrets.ApiKey
    Invoke-Compose @(
        "exec", "-T",
        "-e", "OLA_BOOTSTRAP_TENANT_ID",
        "-e", "OLA_BOOTSTRAP_API_KEY",
        "ola", "python", "scripts/bootstrap_local_tenant.py"
    )
    Remove-Item Env:OLA_BOOTSTRAP_TENANT_ID -ErrorAction SilentlyContinue
    Remove-Item Env:OLA_BOOTSTRAP_API_KEY -ErrorAction SilentlyContinue

    $chatBody = @{
        messages = @(@{ role = "user"; content = "Odpowiedz dokładnie: OLA_LOCAL_CHAT_READY" })
    } | ConvertTo-Json -Depth 6
    $headers = @{ "X-API-Key" = $script:Secrets.ApiKey }
    $chat = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/chat" -Method Post -Headers $headers -ContentType "application/json" -Body $chatBody -TimeoutSec 90
    if ($chat.status -ne "COMPLETED_UNVERIFIED" -or -not $chat.message -or $chat.provider -ne "ollama") {
        throw "NINA local chat smoke test did not return COMPLETED_UNVERIFIED from Ollama."
    }

    $ninaTask = "Calculate 17 * 23 and return the exact verified result 391."
    $ninaBody = @{
        task = $ninaTask
        requested_tools = @("safe_expression", "llm_agent")
    } | ConvertTo-Json -Depth 6
    $nina = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/nina-run" -Method Post -Headers $headers -ContentType "application/json" -Body $ninaBody -TimeoutSec 180
    if ($nina.nina.status -ne "VERIFIED" -or
        $nina.igor.status -ne "VERIFIED" -or
        $nina.provenance.status -ne "VERIFIED" -or
        $nina.replay_verification.status -ne "VERIFIED" -or
        $nina.policy.status -ne "VERIFIED" -or
        $nina.status_fields.HUMAN_GATE -ne "REVIEW" -or
        $nina.human_gate.status -ne "BLOCK") {
        throw "NINA/IGOR runtime smoke test did not return verified evidence with the Human Gate still blocked."
    }

    Invoke-Compose @(
        "exec", "-T", "ola", "python", "scripts/verify_agent_runtime.py",
        "--tenant-id", $script:Secrets.TenantId,
        "--run-id", $nina.run_id,
        "--expected-commit", $source.Sha,
        "--expected-task", $ninaTask,
        "--expected-result", "391",
        "--expected-provider", "ollama",
        "--expected-model", $Model,
        "--expected-invocation-type", "real_llm"
    )

    $proof = [ordered]@{
        schema = "ola-desktop-smoke/v1"
        source_commit = $source.Sha
        health = "VERIFIED"
        readiness = "VERIFIED"
        chat = "COMPLETED_UNVERIFIED"
        chat_provider = $chat.provider
        chat_model = $chat.model
        nina = "VERIFIED"
        igor = "VERIFIED"
        provenance = "VERIFIED"
        replay = "VERIFIED"
        policy = "VERIFIED"
        human_gate = "REVIEW"
        run_id = $nina.run_id
        checked_at_utc = [DateTime]::UtcNow.ToString("o")
    }
    $proof | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $DataRoot "last-smoke-proof.json") -Encoding UTF8

    Write-Status "NINA odpowiada przez lokalny Ollama. Otwieram panel OLA."
    Open-Ola
    Write-Status "OLA di-OS uruchomiona. Skrót znajduje się na pulpicie."
    exit 0
}
catch {
    $message = $_.Exception.Message
    Write-Output "[BLOCKED] $message"
    try {
        $timestamp = [DateTime]::UtcNow.ToString("o")
        Add-Content -LiteralPath $LauncherLogPath -Value "$timestamp [BLOCKED] $message" -Encoding UTF8
    } catch { }
    Write-Output "[INFO] Log i dane lokalne: $DataRoot"
    exit 1
}
