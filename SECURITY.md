# 安全策略 (Security Policy)

## 安全设计原则
- **默认零信任**：所有节点间通信均强制使用基于 Ed25519 SPKI 指纹钉扎的双向 mTLS 1.3 与 SPAKE2 密钥协商。
- **防回环滥用**：`rpc-server` 严格绑定在 `127.0.0.1`，仅通过 mTLS 加密隧道对已授权节点暴露；本地控制接口强制校验 Host、Origin 与 Bearer Token。
- **零提示词落盘**：`mobiusd` 网关与中继绝不把用户的 Prompt 或模型回复写入磁盘或审计日志。

## 如何上报安全漏洞
请**不要**在公开的 GitHub Issue 或 Pull Request 中披露安全漏洞细节。

请通过本仓库页面的 **Security → Advisories → Report a vulnerability（GitHub Private Vulnerability Reporting）** 私密提交漏洞报告，包含：
1. 受影响的版本与平台；
2. 复现步骤或最小 PoC；
3. 潜在影响评估。
