import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  HardDrive,
  Lock,
  MessageSquare,
  Network,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { apiRequest, AuditEvent, ModelEntry, PeerState, SystemStatus } from './types';

type Tab = 'mesh' | 'security' | 'models' | 'playground' | 'guard';

const guardBadge: Record<string, string> = {
  READY: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  BUSY: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  DRAINING: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  EVICTED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  OFFLINE: 'bg-slate-700/40 text-slate-400 border-slate-600/40',
};

export function App() {
  const [tab, setTab] = useState<Tab>('mesh');
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [peers, setPeers] = useState<{ trusted: PeerState[]; discovered_lan: { nonce: string; addr: string }[]; revoked: unknown[] }>({
    trusted: [],
    discovered_lan: [],
    revoked: [],
  });
  const [models, setModels] = useState<ModelEntry[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [plugins, setPlugins] = useState<{ kind: string; description: string; capabilities: string[]; safe_builtin: boolean }[]>([]);
  const [errMsg, setErrMsg] = useState<string>('');
  const [busyMsg, setBusyMsg] = useState<string>('');

  // Pairing inputs
  const [pairCodeInfo, setPairCodeInfo] = useState<{ code: string; mesh_addr: string } | null>(null);
  const [joinAddr, setJoinAddr] = useState('');
  const [joinCode, setJoinCode] = useState('');
  const [relayInput, setRelayInput] = useState('');
  const [syncPeerId, setSyncPeerId] = useState('');
  const [syncAddr, setSyncAddr] = useState('');
  const [syncModelId, setSyncModelId] = useState('');

  // Model download & playground
  const [dlRepo, setDlRepo] = useState('Qwen/Qwen2.5-0.5B-Instruct-GGUF');
  const [dlFile, setDlFile] = useState('qwen2.5-0.5b-instruct-q4_k_m.gguf');
  const [forceDist, setForceDist] = useState(false);
  const [prompt, setPrompt] = useState('用一句话介绍分布式算力网络。');
  const [chatReply, setChatReply] = useState('');

  const refreshAll = async () => {
    try {
      const [st, pr, md, au, pl] = await Promise.all([
        apiRequest<SystemStatus>('GET', '/api/v1/status'),
        apiRequest<{ trusted: PeerState[]; discovered_lan: { nonce: string; addr: string }[]; revoked: unknown[] }>('GET', '/api/v1/peers'),
        apiRequest<{ models: ModelEntry[] }>('GET', '/api/v1/models'),
        apiRequest<{ events: AuditEvent[] }>('GET', '/api/v1/security/audit'),
        apiRequest<{ plugins: { kind: string; description: string; capabilities: string[]; safe_builtin: boolean }[] }>('GET', '/api/v1/plugins'),
      ]);
      setStatus(st);
      setPeers(pr);
      setModels(md.models || []);
      setAudit((au.events || []).slice().reverse());
      setPlugins(pl.plugins || []);
      setErrMsg('');
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    void refreshAll();
    const id = setInterval(() => void refreshAll(), 4000);
    return () => clearInterval(id);
  }, []);

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setBusyMsg(label);
    setErrMsg('');
    try {
      await fn();
      await refreshAll();
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyMsg('');
    }
  };

  const sendChat = async () => {
    if (!status) return;
    setChatReply('正在调度推理...');
    try {
      const payload = {
        model: status.deployment?.model.id || 'auto',
        messages: [{ role: 'user', content: prompt }],
        stream: false,
      };
      const res = await fetch(`${status.gateway_url}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        setChatReply(`网关返回 ${res.status}: ${await res.text()}`);
        return;
      }
      const data = await res.json();
      setChatReply(data?.choices?.[0]?.message?.content || JSON.stringify(data));
    } catch (e) {
      setChatReply(`请求失败: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  if (!status && !errMsg) {
    return (
      <div className="flex h-screen items-center justify-center bg-slate-950 text-slate-300">
        <RefreshCw className="mr-2 h-5 w-5 animate-spin text-cyan-400" />
        正在连接本地守护进程 mobiusd...
      </div>
    );
  }

  return (
    <div className="flex h-screen flex-col bg-slate-950 text-slate-100">
      {/* Top Bar */}
      <header className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/70 px-5 py-3">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
            <Network className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight">莫比乌斯 · MobiusMesh</h1>
            <p className="text-xs text-slate-400">
              {status ? `${status.node_name} · ${status.peer_id.slice(0, 14)} · 网关 ${status.gateway_url}` : '未连接'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {status && (
            <>
              <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${guardBadge[status.guard.state] || ''}`}>
                {status.guard.state} ({status.guard.mode})
              </span>
              <button
                onClick={() =>
                  runAction('切换隐身模式', () =>
                    apiRequest('POST', '/api/v1/security/mode', {
                      mode: status.security_mode === 'stealth' ? 'zero-trust' : 'stealth',
                    }),
                  )
                }
                className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  status.security_mode === 'stealth'
                    ? 'border-violet-500/40 bg-violet-500/15 text-violet-300'
                    : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-600'
                }`}
              >
                <Lock className="h-3.5 w-3.5" />
                {status.security_mode === 'stealth' ? '隐身模式已开启' : '双层零信任'}
              </button>
              <button
                onClick={() =>
                  runAction('触发紧急熔断隔离', () =>
                    apiRequest('POST', status.panic.panicked ? '/api/v1/security/unpanic' : '/api/v1/security/panic'),
                  )
                }
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  status.panic.panicked
                    ? 'bg-amber-500 text-slate-950 hover:bg-amber-400'
                    : 'bg-rose-600 text-white hover:bg-rose-500'
                }`}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {status.panic.panicked ? '解除熔断锁定' : '一键熔断隔离'}
              </button>
            </>
          )}
        </div>
      </header>

      {status?.panic.panicked && (
        <div className="border-b border-rose-500/40 bg-rose-950/60 px-5 py-2 text-xs text-rose-200">
          当前节点处于【紧急熔断锁定状态】（{status.panic.reason}）：所有网络监听、网关推理与引擎子进程已切断并写入 panic.lock，需手动点击“解除熔断锁定”恢复。
        </div>
      )}
      {errMsg && (
        <div className="border-b border-amber-500/30 bg-amber-950/50 px-5 py-2 text-xs text-amber-200">{errMsg}</div>
      )}
      {busyMsg && (
        <div className="border-b border-cyan-500/30 bg-cyan-950/40 px-5 py-1.5 text-xs text-cyan-200">{busyMsg}...</div>
      )}

      {/* Body */}
      <div className="flex flex-1 overflow-hidden">
        <nav className="w-52 border-r border-slate-800/80 bg-slate-900/40 p-3 space-y-1">
          {[
            { id: 'mesh', label: '集群拓扑', icon: Activity },
            { id: 'security', label: '配对与安全', icon: Shield },
            { id: 'models', label: '模型与引擎', icon: HardDrive },
            { id: 'playground', label: '对话与网关', icon: MessageSquare },
            { id: 'guard', label: '守护与插件', icon: Cpu },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id as Tab)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition ${
                  tab === item.id ? 'bg-cyan-500/15 text-cyan-300 font-medium' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <main className="flex-1 overflow-y-auto p-6">
          {tab === 'mesh' && status && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                  <div className="text-xs text-slate-400">本机显卡与后端</div>
                  <div className="mt-1 text-base font-semibold">
                    {status.hardware.gpus?.[0]?.name || `${status.hardware.cpu_cores} 核 CPU`}
                  </div>
                  <div className="mt-2 text-xs text-slate-400">
                    可用显存 {status.hardware.gpus?.[0]?.vram_free_mb ?? Math.round(status.hardware.ram_free_mb / 2)} MB · 温度{' '}
                    {status.hardware.gpus?.[0]?.temp_c ?? '-'}°C
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                  <div className="text-xs text-slate-400">已配对在线节点</div>
                  <div className="mt-1 text-2xl font-bold text-cyan-400">{peers.trusted.filter((p) => p.online).length} / {peers.trusted.length}</div>
                  <div className="mt-1 text-xs text-slate-400">
                    监听地址：{(status.mesh_addrs && status.mesh_addrs.length > 0 ? status.mesh_addrs.join(' | ') : status.mesh_addr) || '已隔离'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                  <div className="text-xs text-slate-400">当前推理部署</div>
                  <div className="mt-1 text-base font-semibold">
                    {status.deployment ? status.deployment.model.id : '尚未加载模型'}
                  </div>
                  <div className="mt-1 text-xs text-slate-400">
                    {status.deployment ? `${status.deployment.plan.mode} · ${status.deployment.plan.reason}` : '前往“模型与引擎”一键加载'}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <h2 className="mb-3 text-sm font-semibold text-slate-200">本机网络链路（USB4 / 局域网 / VPN）</h2>
                <div className="space-y-2">
                  {(status.hardware.interfaces || []).map((ifc) => (
                    <div key={ifc.name} className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2 text-xs">
                      <div>
                        <span className="font-medium text-slate-200">{ifc.name}</span>{' '}
                        <span className="text-slate-500">({ifc.description})</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-slate-800 px-2 py-0.5 uppercase text-cyan-300">{ifc.kind}</span>
                        <span className="text-slate-400">{ifc.addrs.join(', ')}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {tab === 'security' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                  <h2 className="text-sm font-semibold flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-emerald-400" /> 生成 6 位 SPAKE2 配对码（本机作为接收方）
                  </h2>
                  <button
                    onClick={() =>
                      runAction('生成配对码', async () => {
                        const res = await apiRequest<{ code: string; mesh_addr: string }>('POST', '/api/v1/pair/start');
                        setPairCodeInfo(res);
                      })
                    }
                    className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium hover:bg-cyan-500"
                  >
                    生成一次性配对码
                  </button>
                  {pairCodeInfo && (
                    <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/30 p-3 text-xs">
                      <div className="text-2xl font-mono font-bold tracking-widest text-cyan-300">{pairCodeInfo.code}</div>
                      <div className="mt-1 text-slate-400">对端输入地址：{pairCodeInfo.mesh_addr}</div>
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                  <h2 className="text-sm font-semibold">主动配对远端节点</h2>
                  <input
                    value={joinAddr}
                    onChange={(e) => setJoinAddr(e.target.value)}
                    placeholder="对端地址 如 192.168.1.50:51234"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
                  />
                  <input
                    value={joinCode}
                    onChange={(e) => setJoinCode(e.target.value)}
                    placeholder="6 位配对码"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
                  />
                  <button
                    onClick={() =>
                      runAction('SPAKE2 双向认证配对', () =>
                        apiRequest('POST', '/api/v1/pair/join', { addr: joinAddr, code: joinCode, role: 'worker' }),
                      )
                    }
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium hover:bg-emerald-500"
                  >
                    验证并建立 mTLS 信任
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <h2 className="mb-3 text-sm font-semibold">信任节点与分权 ACL（支持即时吊销）</h2>
                {peers.trusted.length === 0 ? (
                  <p className="text-xs text-slate-500">暂无已信任节点。</p>
                ) : (
                  <div className="space-y-2">
                    {peers.trusted.map((p) => (
                      <div key={p.peer.peer_id} className="flex items-center justify-between rounded-lg bg-slate-950/70 px-3 py-2 text-xs">
                        <div>
                          <span className="font-medium">{p.heartbeat?.node_name || p.peer.display_name}</span>
                          <span className="ml-2 text-slate-500">{p.peer.peer_id.slice(0, 14)}</span>
                          <span className={`ml-2 rounded px-1.5 py-0.5 ${p.online ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}>
                            {p.online ? '在线' : '离线'}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <select
                            value={p.peer.role}
                            onChange={(e) =>
                              runAction('更新节点权限', () =>
                                apiRequest('POST', '/api/v1/peers/role', { peer_id: p.peer.peer_id, role: e.target.value }),
                              )
                            }
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs"
                          >
                            <option value="worker">worker (可算力池化)</option>
                            <option value="client-only">client-only (仅调用)</option>
                          </select>
                          <button
                            onClick={() =>
                              runAction('吊销节点', () => apiRequest('POST', '/api/v1/peers/revoke', { peer_id: p.peer.peer_id }))
                            }
                            className="rounded bg-rose-600/80 px-2.5 py-1 text-xs hover:bg-rose-500"
                          >
                            立即吊销
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">WAN 自建中继 (Relay)</h2>
                  <span className="text-[11px] text-slate-400">当前: {(status?.custom_relays || []).join(', ') || '未配置'}</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  Relay 仅转发端到端 mTLS 1.3 密文，看不到 Prompt，仅可见节点 ID 与流量字节。多个地址可用逗号分隔。
                </p>
                <div className="flex gap-2">
                  <input
                    value={relayInput}
                    onChange={(e) => setRelayInput(e.target.value)}
                    placeholder="如 relay.example.com:4001"
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
                  />
                  <button
                    onClick={() =>
                      runAction('保存 Relay 中继配置', () =>
                        apiRequest('POST', '/api/v1/config/relays', {
                          custom_relays: relayInput
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean),
                        }),
                      )
                    }
                    className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium hover:bg-cyan-500"
                  >
                    保存并连接
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <h2 className="mb-2 text-sm font-semibold">脱敏安全审计日志（零提示词落盘）</h2>
                <div className="max-h-48 overflow-y-auto space-y-1 font-mono text-[11px] text-slate-400">
                  {audit.map((ev, i) => (
                    <div key={i}>
                      [{ev.ts}] {ev.ev} {ev.peer ? `peer=${ev.peer}` : ''} {ev.transport ? `via=${ev.transport}` : ''} {ev.err ? `msg=${ev.err}` : ''}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {tab === 'models' && status && (
            <div className="space-y-6">
              <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div>
                  <div className="text-sm font-semibold">底层引擎：llama.cpp ({status.runtime.build_tag})</div>
                  <div className="text-xs text-slate-400">
                    {status.runtime.installed
                      ? `已安装 (${status.runtime.backend}) · SHA-256 校验: ${status.runtime.verified ? '通过' : '异常'} · RPC 支持: ${status.runtime.rpc_supported ? '是' : '否'}`
                      : '尚未安装受管运行时（支持自动按显卡拉取并锁版本）'}
                  </div>
                </div>
                <button
                  onClick={() => runAction('安装并校验 llama.cpp 运行时', () => apiRequest('POST', '/api/v1/runtime/install', {}))}
                  className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium hover:bg-cyan-500"
                >
                  {status.runtime.installed ? '重新校验 / 修复' : '一键安装运行时'}
                </button>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">内置模型下载（支持 hf-mirror 国内镜像断点续传）</h2>
                  <button
                    onClick={() => runAction('扫描本地与 Ollama/LM Studio 模型', () => apiRequest('POST', '/api/v1/models/scan'))}
                    className="rounded border border-slate-700 px-2.5 py-1 text-xs hover:border-slate-500"
                  >
                    重新扫描本地目录
                  </button>
                </div>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                  <input value={dlRepo} onChange={(e) => setDlRepo(e.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs" />
                  <input value={dlFile} onChange={(e) => setDlFile(e.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs" />
                  <button
                    onClick={() =>
                      runAction(`下载模型 ${dlFile}`, () =>
                        apiRequest('POST', '/api/v1/models/download', { repo_id: dlRepo, filename: dlFile }),
                      )
                    }
                    className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium hover:bg-emerald-500"
                  >
                    从镜像下载 GGUF
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">从节点同步模型 (HTTP Range 断点续传)</h2>
                  {status.sync_addr && <span className="text-[11px] text-slate-400">本机同步端点: {status.sync_addr}</span>}
                </div>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                  <input
                    value={syncPeerId}
                    onChange={(e) => setSyncPeerId(e.target.value)}
                    placeholder="对端 PeerID (mm_...)"
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    value={syncAddr}
                    onChange={(e) => setSyncAddr(e.target.value)}
                    placeholder="对端 Sync 地址 (ip:port)"
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    value={syncModelId}
                    onChange={(e) => setSyncModelId(e.target.value)}
                    placeholder="模型 ID (如 stories15M-q4_0)"
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <button
                    onClick={() =>
                      runAction(`同步模型 ${syncModelId}`, () =>
                        apiRequest('POST', '/api/v1/models/sync', {
                          peer_id: syncPeerId,
                          sync_addr: syncAddr,
                          model_id: syncModelId,
                        }),
                      )
                    }
                    className="rounded bg-cyan-600 px-3 py-1.5 text-xs font-medium hover:bg-cyan-500"
                  >
                    mTLS 断点拉取
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">可用模型列表</h2>
                  <div className="flex items-center gap-4">
                    <label className="flex items-center gap-2 text-xs text-slate-400">
                      <input
                        type="checkbox"
                        checked={Boolean(status.allow_cross_vendor_split)}
                        onChange={(e) =>
                          runAction('更新异构切分策略', () =>
                            apiRequest('POST', '/api/v1/config/split-policy', { allow_cross_vendor_split: e.target.checked }),
                          )
                        }
                      />
                      允许异构跨后端切分 (如 CUDA+CPU/Vulkan)
                    </label>
                    <label className="flex items-center gap-2 text-xs text-slate-400">
                      <input type="checkbox" checked={forceDist} onChange={(e) => setForceDist(e.target.checked)} />
                      强制跨节点 RPC 分布式切分测试
                    </label>
                  </div>
                </div>
                {models.length === 0 ? (
                  <p className="text-xs text-slate-500">未发现 GGUF 模型，可先点击上方扫描或下载测试模型。</p>
                ) : (
                  <div className="space-y-2">
                    {models.map((m) => (
                      <div key={m.path} className="flex items-center justify-between rounded-lg bg-slate-950/70 px-3 py-2 text-xs">
                        <div>
                          <div className="font-medium text-slate-200">{m.id}</div>
                          <div className="text-slate-500">
                            来源 {m.source} · 大小 {Math.round(m.size_bytes / (1024 * 1024))} MB · 预估显存 {m.estimated_vram_mb} MB
                          </div>
                        </div>
                        <button
                          onClick={() =>
                            runAction(`加载模型 ${m.id}`, () =>
                              apiRequest('POST', '/api/v1/models/load', { model_id: m.id, force_distributed: forceDist }),
                            )
                          }
                          className="flex items-center gap-1 rounded bg-cyan-600 px-3 py-1.5 text-xs font-medium hover:bg-cyan-500"
                        >
                          <Play className="h-3.5 w-3.5" /> 加载运行
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'playground' && status && (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-300">
                <div className="font-semibold text-slate-100">统一本地 AI 网关已就绪</div>
                <div className="mt-1 font-mono text-cyan-300">OpenAI Base URL: {status.gateway_url}/v1 | Ollama: {status.gateway_url}</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <textarea
                  rows={3}
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm"
                />
                <button onClick={sendChat} className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium hover:bg-cyan-500">
                  <Zap className="h-3.5 w-3.5" /> 发送至集群网关
                </button>
                {chatReply && (
                  <pre className="whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-200">{chatReply}</pre>
                )}
              </div>
            </div>
          )}

          {tab === 'guard' && status && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <h2 className="text-sm font-semibold">高功耗防打扰守护策略</h2>
                <div className="flex gap-2">
                  {[
                    { id: 'full', label: '满血常驻 (90% 显存)' },
                    { id: 'balanced', label: '均衡守护 (默认 70%)' },
                    { id: 'idle_only', label: '仅闲时贡献' },
                  ].map((m) => (
                    <button
                      key={m.id}
                      onClick={() => runAction('切换守护档位', () => apiRequest('POST', '/api/v1/guard', { mode: m.id }))}
                      className={`rounded-lg border px-3 py-1.5 text-xs ${
                        status.guard.mode === m.id ? 'border-cyan-500 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
                <div className="flex gap-2 pt-2">
                  <button
                    onClick={() =>
                      runAction('模拟全屏游戏触发 DRAINING', () =>
                        apiRequest('POST', '/api/v1/guard/simulate', { sim: { force_fullscreen: true } }),
                      )
                    }
                    className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-300"
                  >
                    模拟全屏游戏退让
                  </button>
                  <button
                    onClick={() =>
                      runAction('清除模拟状态', () => apiRequest('POST', '/api/v1/guard/simulate', { clear: true }))
                    }
                    className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300"
                  >
                    恢复正常监测
                  </button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <h2 className="text-sm font-semibold flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-cyan-400" /> 已注册算力 Executor 插件口
                </h2>
                <div className="space-y-2">
                  {plugins.map((pl) => (
                    <div key={pl.kind} className="flex items-center justify-between rounded-lg bg-slate-950/70 px-3 py-2 text-xs">
                      <div>
                        <div className="font-medium text-slate-200">{pl.kind}</div>
                        <div className="text-slate-500">{pl.description}</div>
                      </div>
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-cyan-300">{pl.capabilities.join(' · ')}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
