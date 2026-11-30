$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"

$startSh = @'
#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$DIR/mobiusd"

BACKEND="${MOBIUS_BACKEND:-auto}"
GUARD="${MOBIUS_GUARD:-balanced}"
NODE_NAME="${MOBIUS_NODE_NAME:-$(hostname)}"

echo "[MobiusMesh] Starting Ubuntu Worker ($NODE_NAME, backend=$BACKEND, guard=$GUARD)..."
exec "$DIR/mobiusd" --headless \
  --node-name "$NODE_NAME" \
  --guard-mode "$GUARD" \
  --backend "$BACKEND" \
  --auto-install-runtime \
  --auto-pair \
  --accept-worker \
  "$@"
'@ -replace "`r`n", "`n"

$readme = @'
# 莫比乌斯 · MobiusMesh Ubuntu 算力节点部署指南

## 1. 解压并赋权
```bash
unzip mobiusmesh-ubuntu-x64.zip -d ~/mobiusmesh-worker
cd ~/mobiusmesh-worker
chmod +x mobiusd start-worker.sh
```

## 2. 一键启动（自动检测显卡、拉取锁版本 llama.cpp b12823 并生成配对码）
```bash
./start-worker.sh
```
> 首次启动会自动联网校验并安装对应后端（NVIDIA CUDA / Vulkan / CPU）。如果机器在局域网防火墙后，请放行终端显示的 `TCP` 端口，或关闭 `ufw` 对局域网的拦截。

## 3. 与 Windows 主力机配对
1. 在 Windows 端打开 **莫比乌斯 · MobiusMesh** 桌面客户端（`desktop` 目录下 `npm start`）。
2. 进入「配对与安全」→「主动配对远端节点」：
   - 填入 Ubuntu 终端输出的 **可直连地址**（如 `192.168.x.x:xxxxx`）和 **6位配对码**。
   - 点击「验证并建立 mTLS 信任」。
3. 进入「模型与引擎」→ 勾选 **允许异构跨后端切分**（若需强制测试双机联合可勾选 **强制跨节点 RPC 分布式切分测试**）→ 点击模型「加载运行」。

## 4. 常用参数
- 指定后端：`MOBIUS_BACKEND=cpu ./start-worker.sh`（可选 `auto | cuda | vulkan | rocm | cpu`）
- 纯静态隐身模式（不发局域网 mDNS）：`./start-worker.sh --stealth`
- 查看硬件与运行时诊断：`./mobiusd doctor`
- 紧急熔断隔离 / 解除：`./mobiusd panic` / `./mobiusd unpanic`
'@ -replace "`r`n", "`n"

foreach ($arch in @(@{ Name = "x64"; Bin = "mobiusd-linux-amd64" }, @{ Name = "arm64"; Bin = "mobiusd-linux-arm64" })) {
    $stage = Join-Path $Dist ("ubuntu-" + $arch.Name)
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null

    Copy-Item (Join-Path $Dist $arch.Bin) (Join-Path $stage "mobiusd") -Force
    [System.IO.File]::WriteAllText((Join-Path $stage "start-worker.sh"), $startSh, (New-Object System.Text.UTF8Encoding $false))
    [System.IO.File]::WriteAllText((Join-Path $stage "README-UBUNTU.md"), $readme, (New-Object System.Text.UTF8Encoding $false))

    $zipPath = Join-Path $Dist ("mobiusmesh-ubuntu-" + $arch.Name + ".zip")
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -CompressionLevel Optimal
    Write-Host "Packaged:" $zipPath

    if ($arch.Name -eq "x64") {
        $tgzPath = Join-Path $Dist "mobiusmesh-ubuntu-x64.tar.gz"
        if (Test-Path $tgzPath) { Remove-Item $tgzPath -Force }
        tar.exe -czf $tgzPath -C $stage .
        if ($LASTEXITCODE -ne 0) { throw "tar.exe failed for ubuntu x64" }

        $runStub = @'
#!/usr/bin/env bash
set -euo pipefail
TARGET_DIR="${MOBIUS_INSTALL_DIR:-$HOME/mobiusmesh-worker}"
mkdir -p "$TARGET_DIR"
ARCHIVE_LINE=$(awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit 0}' "$0")
tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$TARGET_DIR"
chmod +x "$TARGET_DIR/mobiusd" "$TARGET_DIR/start-worker.sh"
echo "[MobiusMesh] Extracted to $TARGET_DIR"
if [[ "${MOBIUS_EXTRACT_ONLY:-0}" == "1" ]]; then
  exit 0
fi
exec "$TARGET_DIR/start-worker.sh" "$@"
__ARCHIVE_BELOW__
'@ -replace "`r`n", "`n"
        if (-not $runStub.EndsWith("`n")) { $runStub += "`n" }

        $runPath = Join-Path $Dist "mobiusmesh-ubuntu-x64.run"
        $stubBytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($runStub)
        $tgzBytes = [System.IO.File]::ReadAllBytes($tgzPath)
        $outStream = [System.IO.File]::Open($runPath, [System.IO.FileMode]::Create)
        try {
            $outStream.Write($stubBytes, 0, $stubBytes.Length)
            $outStream.Write($tgzBytes, 0, $tgzBytes.Length)
        } finally {
            $outStream.Close()
        }
        Write-Host "Packaged self-extracting installer:" $runPath
    }
}
