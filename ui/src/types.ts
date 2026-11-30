export interface GPUInfo {
  index: number;
  vendor: string;
  name: string;
  backend: string;
  vram_total_mb: number;
  vram_free_mb: number;
  temp_c: number;
  power_w: number;
  util_pct: number;
}

export interface NetLink {
  name: string;
  description: string;
  kind: string;
  addrs: string[];
  link_speed_mbps: number;
}

export interface HardwareProfile {
  node_id: string;
  node_name: string;
  os: string;
  arch: string;
  cpu_cores: number;
  ram_total_mb: number;
  ram_free_mb: number;
  gpus: GPUInfo[];
  on_ac_power: boolean;
  has_battery: boolean;
  battery_pct: number;
  user_idle_sec: number;
  fullscreen_3d: boolean;
  interfaces: NetLink[];
  llama_build_tag: string;
}

export interface GuardSnapshot {
  state: 'READY' | 'BUSY' | 'DRAINING' | 'EVICTED' | 'OFFLINE';
  mode: 'full' | 'balanced' | 'idle_only';
  reason?: string;
  vram_cap_ratio: number;
}

export interface RuntimeStatus {
  installed: boolean;
  build_tag: string;
  backend: string;
  rpc_supported: boolean;
  verified: boolean;
  error?: string;
}

export interface ModelEntry {
  id: string;
  name: string;
  path: string;
  source: string;
  size_bytes: number;
  estimated_vram_mb: number;
  architecture?: string;
  block_count?: number;
}

export interface AuditEvent {
  ts: string;
  ev: string;
  peer?: string;
  role?: string;
  transport?: string;
  dir?: string;
  dur_ms?: number;
  err?: string;
}

export interface PeerState {
  peer: {
    peer_id: string;
    spki_sha256: string;
    display_name: string;
    role: 'worker' | 'client-only';
    addresses: string[];
  };
  heartbeat?: {
    node_name: string;
    guard_state: string;
    backend: string;
    vram_free_mb: number;
    temp_c: number;
    on_ac_power: boolean;
  };
  links?: { addr: string; kind: string; rtt_ms: number; bandwidth_mbps: number }[];
  online: boolean;
}

export interface SystemStatus {
  peer_id: string;
  spki_sha256: string;
  node_name: string;
  mesh_addr: string;
  mesh_addrs?: string[];
  sync_addr?: string;
  custom_relays?: string[];
  gateway_url: string;
  security_mode: 'zero-trust' | 'stealth';
  allow_cross_vendor_split?: boolean;
  panic: { panicked: boolean; reason?: string; timestamp?: string };
  hardware: HardwareProfile;
  guard: GuardSnapshot;
  runtime: RuntimeStatus;
  deployment?: {
    task_id: string;
    model: ModelEntry;
    plan: { mode: string; tensor_split?: string; nodes: { node_name: string; weight: number; alloc_vram_mb: number }[]; reason: string };
    endpoint: string;
  };
  download_mirror: string;
}

declare global {
  interface Window {
    mobius?: {
      request: <T = unknown>(method: string, path: string, body?: unknown) => Promise<T>;
      gatewayChat: (payload: unknown) => Promise<Response | { ok: boolean; status: number; body: string }>;
      onEvent: (cb: (ev: { type: string; data: unknown }) => void) => () => void;
    };
  }
}

export async function apiRequest<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  if (window.mobius?.request) {
    return window.mobius.request<T>(method, path, body);
  }
  const res = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  return res.json();
}
