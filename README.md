# 莫比乌斯 · MobiusMesh

**莫比乌斯（MobiusMesh）** 是一个本地优先、零信任加密的跨平台分布式 AI 算力网络。它可以把你手头的多台闲置电脑（Windows / Linux / macOS，支持异构 GPU 与 CPU）串联成一个统一的本地大模型算力池，并对外提供标准 OpenAI 与 Ollama 兼容网关。

---

## 核心特性

- **多机分布式推理（`llama.cpp b12823`）**：按可用显存与链路延迟自动计算切分比例，支持单机本地加载与跨机 `ggml-rpc` 张量/层切分（含 CUDA + Vulkan / CPU 异构组合）。
- **零信任加密与反渗透**：
  - Ed25519 SPKI 证书钉扎的双向 **mTLS 1.3**。
  - **RFC 9382 SPAKE2** 6 位一次性配对码（Argon2id + TLS exporter 绑定 + 失败锁定）。
  - 远端分权 ACL（`worker` / `client-only`）、即时吊销黑名单（`revoked.json`）、一键隐身模式（关闭局域网 UDP 广播）、一键熔断隔离（`panic.lock`）。
  - 零提示词落盘：审计日志只记录事件、对端与耗时，不记录任何 Prompt 或回复内容。
- **USB4 / 局域网 / 自建 WAN 中继**：
  - 链路自动择优：`USB4 / Thunderbolt > 有线以太网 > Wi-Fi > VPN > 虚拟机网卡`。
  - 内置纯 Go **Circuit Relay**（`mobiusd relay`），外层 TLS 1.3 + Ed25519 鉴权，内层端到端 mTLS 1.3，中继节点看不到任何对话明文。
  - 节点间支持 **HTTP `Range` + `ETag` + SHA-256** 断点续传同步 `.gguf` 模型。
- **高功耗防打扰守护**：支持 `full` / `balanced` / `idle_only` 三档策略，检测到全屏 3D/游戏、高热、拔掉电源或键鼠活跃时自动优雅退让与驱逐。
- **统一本地网关 & 可扩展 `Executor`**：默认监听 `http://127.0.0.1:11435`（OpenAI `/v1` + Ollama `/api`），内置可扩展执行器接口。

---

## 快速开始

### 1. 直接下载使用（推荐）
前往 **GitHub Releases** 下载对应平台压缩包：
- **Windows 桌面端**：下载 `MobiusMesh-Windows-Portable-x64.zip`，解压后双击 `MobiusMesh.exe`。
- **Ubuntu / Linux 算力节点**：下载 `mobiusmesh-ubuntu-x64.run`（或 `.zip`）：
  ```bash
  chmod +x mobiusmesh-ubuntu-x64.run
  ./mobiusmesh-ubuntu-x64.run
  ```
- **自建跨网中继（可选）**：在公网服务器上运行：
  ```bash
  ./mobiusd-linux-amd64 relay --listen :4001
  ```

### 2. 从源码构建
需要 Go 1.23+ 与 Node.js 20+：
```bash
# 运行 Go 单元测试（纯静态编译，无需 CGO）
CGO_ENABLED=0 go test -v ./internal/...

# 编译守护进程
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/mobiusd ./cmd/mobiusd

# 构建前端与桌面端
cd ui && npm ci && npm run build
cd ../desktop && npm ci && npm run build
```

---

## 反馈与建议

- Bug 反馈与功能建议请直接提交至 **[GitHub Issues](../../issues)**（已内置结构化模板，请勿在 Issue 中粘贴私钥、Token 或公网敏感 IP）。
- 使用讨论与经验交流欢迎使用 **[GitHub Discussions](../../discussions)**。
- 安全漏洞请勿公开提交 Issue，请参考 [SECURITY.md](./SECURITY.md) 通过 GitHub 私有漏洞通道上报。
