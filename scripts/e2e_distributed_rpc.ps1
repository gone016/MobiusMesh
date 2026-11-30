$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Bin = Join-Path $Root "dist\mobiusd.exe"
$CacheDir = Join-Path $env:USERPROFILE ".aethermesh-e2e-cache"
$TmpBase = Join-Path $env:TEMP ("mobiusmesh-e2e-" + [guid]::NewGuid().ToString("N").Substring(0,8))
$MasterDir = Join-Path $TmpBase "master"
$WorkerDir = Join-Path $TmpBase "worker"
New-Item -ItemType Directory -Force -Path $CacheDir, $MasterDir, $WorkerDir, "$MasterDir\models" | Out-Null

$procs = @()
try {
    # Pre-seed runtime/model from local E2E cache if present so re-runs are fast
    $cacheM = Join-Path $CacheDir "runtime-vulkan"
    $cacheW = Join-Path $CacheDir "runtime-cpu"
    if (Test-Path "$cacheM\b12823\manifest.lock.json") {
        New-Item -ItemType Directory -Force -Path "$MasterDir\runtime" | Out-Null
        Copy-Item "$cacheM\b12823" "$MasterDir\runtime\b12823" -Recurse -Force
    }
    if (Test-Path "$cacheW\b12823\manifest.lock.json") {
        New-Item -ItemType Directory -Force -Path "$WorkerDir\runtime" | Out-Null
        Copy-Item "$cacheW\b12823" "$WorkerDir\runtime\b12823" -Recurse -Force
    }
    $cachedModel = Join-Path $CacheDir "stories15M-q4_0.gguf"
    if (Test-Path $cachedModel) {
        Copy-Item $cachedModel "$MasterDir\models\stories15M-q4_0.gguf" -Force
    }

    Write-Host "[1/8] Starting Master & Worker nodes..."
    $mOut = Join-Path $TmpBase "master.out"
    $wOut = Join-Path $TmpBase "worker.out"
    $mErr = Join-Path $TmpBase "master.err"
    $wErr = Join-Path $TmpBase "worker.err"

    $pMaster = Start-Process -FilePath $Bin -ArgumentList @("--headless", "--data-dir", $MasterDir, "--node-name", "e2e-master", "--mesh-addr", "127.0.0.1:0", "--gateway-addr", "127.0.0.1:11439", "--stealth") -RedirectStandardOutput $mOut -RedirectStandardError $mErr -PassThru -WindowStyle Hidden
    $pWorker = Start-Process -FilePath $Bin -ArgumentList @("--headless", "--data-dir", $WorkerDir, "--node-name", "e2e-worker", "--mesh-addr", "127.0.0.1:0", "--gateway-addr", "127.0.0.1:11440", "--stealth") -RedirectStandardOutput $wOut -RedirectStandardError $wErr -PassThru -WindowStyle Hidden
    $procs += $pMaster, $pWorker

    $mBoot = $null; $wBoot = $null
    for ($i = 0; $i -lt 30; $i++) {
        if ((Test-Path $mOut) -and -not $mBoot) {
            $line = Get-Content $mOut -First 1 -ErrorAction SilentlyContinue
            if ($line -and $line.StartsWith("{")) { $mBoot = $line | ConvertFrom-Json }
        }
        if ((Test-Path $wOut) -and -not $wBoot) {
            $line = Get-Content $wOut -First 1 -ErrorAction SilentlyContinue
            if ($line -and $line.StartsWith("{")) { $wBoot = $line | ConvertFrom-Json }
        }
        if ($mBoot -and $wBoot) { break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $mBoot -or -not $wBoot) { throw "Nodes failed to emit bootstrap JSON" }
    Write-Host "Master Control:" $mBoot.control_url "| Worker Mesh:" $wBoot.mesh_addr

    $mHdr = @{ Authorization = "Bearer $($mBoot.token)" }
    $wHdr = @{ Authorization = "Bearer $($wBoot.token)" }

    Write-Host "[2/8] Negative Security Checks (401 without token, 403 DNS Rebinding)..."
    try {
        Invoke-RestMethod -Uri "$($mBoot.control_url)/api/v1/status" -ErrorAction Stop | Out-Null
        throw "Expected 401 without Bearer token"
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -ne 401) { throw "Expected 401, got $($_.Exception.Response.StatusCode.value__)" }
    }
    try {
        Invoke-RestMethod -Uri "$($mBoot.control_url)/api/v1/status" -Headers ($mHdr + @{ Host = "evil.com:1234" }) -ErrorAction Stop | Out-Null
        throw "Expected 403 for DNS Rebinding Host"
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -ne 403) { throw "Expected 403, got $($_.Exception.Response.StatusCode.value__)" }
    }

    Write-Host "[3/8] Installing/verifying locked llama.cpp runtime on both nodes..."
    $rtM = Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/runtime/install" -Headers $mHdr -Body '{"backend":"vulkan"}' -ContentType "application/json" -TimeoutSec 300
    $rtW = Invoke-RestMethod -Method Post -Uri "$($wBoot.control_url)/api/v1/runtime/install" -Headers $wHdr -Body '{"backend":"cpu"}' -ContentType "application/json" -TimeoutSec 300
    if (-not $rtM.installed -or -not $rtM.verified -or -not $rtM.rpc_supported) { throw "Master runtime verification failed" }
    if (-not $rtW.installed -or -not $rtW.verified) { throw "Worker runtime verification failed" }
    if (-not (Test-Path "$cacheM\b12823\manifest.lock.json")) {
        New-Item -ItemType Directory -Force -Path $cacheM | Out-Null
        Copy-Item "$MasterDir\runtime\b12823" "$cacheM\b12823" -Recurse -Force
    }
    if (-not (Test-Path "$cacheW\b12823\manifest.lock.json")) {
        New-Item -ItemType Directory -Force -Path $cacheW | Out-Null
        Copy-Item "$WorkerDir\runtime\b12823" "$cacheW\b12823" -Recurse -Force
    }
    Write-Host "Runtime verified:" $rtM.build_tag "| Master:" $rtM.backend "| Worker:" $rtW.backend

    Write-Host "[4/8] Ensuring tinyllamas stories15M-q4_0.gguf..."
    if (-not (Test-Path "$MasterDir\models\stories15M-q4_0.gguf")) {
        $dlBody = @{ repo_id = "ggml-org/models"; filename = "tinyllamas/stories15M-q4_0.gguf"; mirror = "https://huggingface.co" } | ConvertTo-Json
        $dlRes = Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/models/download" -Headers $mHdr -Body $dlBody -ContentType "application/json" -TimeoutSec 180
        Copy-Item $dlRes.path $cachedModel -Force
    } else {
        Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/models/scan" -Headers $mHdr | Out-Null
    }

    Write-Host "[5/8] Pairing Master <-> Worker via 6-digit SPAKE2 (Argon2id + TLS 1.3)..."
    $pairStart = Invoke-RestMethod -Method Post -Uri "$($wBoot.control_url)/api/v1/pair/start" -Headers $wHdr
    $joinBody = @{ addr = $wBoot.mesh_addr; code = $pairStart.code; role = "worker" } | ConvertTo-Json
    $joined = Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/pair/join" -Headers $mHdr -Body $joinBody -ContentType "application/json"
    $roleBody = @{ peer_id = $mBoot.peer_id; role = "worker" } | ConvertTo-Json
    $null = Invoke-RestMethod -Method Post -Uri "$($wBoot.control_url)/api/v1/peers/role" -Headers $wHdr -Body $roleBody -ContentType "application/json"

    # Wait until Master sees Worker online with heartbeat
    $workerOnline = $false
    for ($i = 0; $i -lt 15; $i++) {
        $peersRes = Invoke-RestMethod -Uri "$($mBoot.control_url)/api/v1/peers" -Headers $mHdr
        $wPeer = $peersRes.trusted | Where-Object { $_.peer.peer_id -eq $wBoot.peer_id }
        if ($wPeer -and $wPeer.online -and $wPeer.heartbeat) {
            $workerOnline = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $workerOnline) { throw "Worker never became online with heartbeat on Master" }
    Write-Host "Paired peer online:" $joined.peer_id

    Write-Host "[6/8] Loading model in FORCED distributed RPC mode (Master + mTLS Tunnel + Worker ggml-rpc-server)..."
    $loadBody = @{ model_id = "stories15M-q4_0"; force_distributed = $true } | ConvertTo-Json
    $dep = Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/models/load" -Headers $mHdr -Body $loadBody -ContentType "application/json" -TimeoutSec 120
    if ($dep.plan.mode -ne "distributed-rpc" -or $dep.plan.nodes.Count -ne 2) {
        throw "Expected distributed-rpc across 2 nodes, got mode=$($dep.plan.mode) nodes=$($dep.plan.nodes.Count)"
    }
    Write-Host "Deployed mode:" $dep.plan.mode "| tensor_split:" $dep.plan.tensor_split "| nodes:" $dep.plan.nodes.Count

    Write-Host "[7/8] Calling unified OpenAI gateway /v1/chat/completions..."
    $chatBody = @{
        model = "stories15M-q4_0"
        messages = @(@{ role = "user"; content = "Once upon a time" })
        max_tokens = 24
        stream = $false
    } | ConvertTo-Json -Depth 4
    $chatRes = Invoke-RestMethod -Method Post -Uri "$($mBoot.gateway_url)/v1/chat/completions" -Body $chatBody -ContentType "application/json" -TimeoutSec 60
    $reply = $chatRes.choices[0].message.content
    Write-Host "Gateway reply:" $reply
    if (-not $reply) { throw "Empty reply from distributed RPC gateway" }

    Write-Host "[8/8] Triggering PANIC SWITCH on Worker and verifying panic.lock persistence..."
    $panicRes = Invoke-RestMethod -Method Post -Uri "$($wBoot.control_url)/api/v1/security/panic" -Headers $wHdr
    if (-not $panicRes.panicked) { throw "Panic lock not active" }
    # Unload Master cleanly too
    Invoke-RestMethod -Method Post -Uri "$($mBoot.control_url)/api/v1/models/unload" -Headers $mHdr | Out-Null
    Start-Sleep -Milliseconds 500
    $orphans = Get-Process -Name "rpc-server","ggml-rpc-server","llama-server" -ErrorAction SilentlyContinue
    if ($orphans) {
        $orphans | Stop-Process -Force -ErrorAction SilentlyContinue
        throw "Found orphan engine processes after panic/unload!"
    }
    if (-not (Test-Path "$WorkerDir\panic.lock")) { throw "panic.lock not persisted on disk!" }
    Write-Host "E2E DISTRIBUTED RPC + SECURITY PANIC VERIFICATION PASSED!"
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Get-Process -Name "rpc-server","ggml-rpc-server","llama-server" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $TmpBase -Recurse -Force -ErrorAction SilentlyContinue
}
