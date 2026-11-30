# 莫比乌斯 · MobiusMesh v0.1.0

首个公开内测版本。支持 Windows、Ubuntu/Linux 与 macOS 多机分布式本地大模型推理与零信任安全互联。

## 主要功能
- **多机分布式推理**：基于锁版本 `llama.cpp b12823`，支持单机加载与跨机 `ggml-rpc` 异构切分（CUDA + Vulkan / CPU）。
- **零信任安全底座**：Ed25519 SPKI 钉扎 mTLS 1.3、RFC 9382 SPAKE2 6 位配对码、即时节点吊销、隐身模式、一键熔断隔离（`panic.lock`）、零提示词落盘。
- **跨网穿透与模型同步**：内置纯 Go `mobiusd relay` 端到端加密中继，以及 mTLS 1.3 HTTP `Range` 断点续传模型同步。
- **防打扰守护**：`full` / `balanced` / `idle_only` 三档策略，自动监测温度、电源与全屏 3D 状态。
- **统一网关**：`http://127.0.0.1:11435` 兼容 OpenAI `/v1` 与 Ollama 接口。

## 下载说明
- **Windows 桌面端**：`MobiusMesh-Windows-Portable-x64.zip`（解压后运行 `MobiusMesh.exe`）
- **Ubuntu / Linux x64 节点**：`mobiusmesh-ubuntu-x64.run`（或 `mobiusmesh-ubuntu-x64.zip`）
- **Linux ARM64 节点**：`mobiusmesh-ubuntu-arm64.zip`
- **SHA-256 校验**：`SHA256SUMS.txt`

> 如遇问题或有改进建议，欢迎在 **Issues** 中反馈。
