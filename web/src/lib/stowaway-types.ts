// lib/stowawayTypes.ts — Stowaway 多级代理管理相关类型（与 server/stowaway*.go JSON 契约一致）。

export type StowawayProtocol = "tcp" | "http" | "ws";

export interface StowawayConfig {
  listen_host: string;
  listen_port: number;
  secret: string;
  protocol: StowawayProtocol;
  tls_enable: boolean;
  domain: string;
  heartbeat: boolean;
  advertise_host: string;
  admin_path: string;
}

export interface StowawayNode {
  id: number;
  parent_id: number;
  layer: number;
  layer_label: string;
  ip: string;
  host: string;
  hostname: string;
  user: string;
  memo: string;
  online: boolean;
  children: number[];
}

export interface StowawayStatus {
  running: boolean;
  pid?: number;
  started_at?: string;
  config: StowawayConfig;
  listen_addr: string;
  addresses: string[];
  connect_host: string;
  nodes: StowawayNode[];
  console: string[];
  ready: boolean;
  message?: string;
  error?: string;
}

export interface StowawayAsset {
  name: string;
  role: "admin" | "agent";
  os: string;
  arch: string;
  label: string;
  size: number;
}

export interface StowawayAssetsResponse {
  items: StowawayAsset[];
}

export interface StowawayHintStep {
  title: string;
  command: string;
}

export interface StowawayHint {
  layer: number;
  layer_label: string;
  asset: string;
  asset_label: string;
  asset_filename: string;
  /** 命令中使用的 Agent 路径（默认 ./<资产名>，可按目标机已有文件自定义） */
  agent_path?: string;
  download_url: string;
  admin_steps: StowawayHintStep[];
  agent_command: string;
  /** 可直接粘贴到 WebShell / RCE 命令执行中的后台运行命令（nohup/start 重定向） */
  background_command?: string;
  notes: string[];
}

export interface StowawayHintRequest {
  asset?: string;
  node_id?: number;
  node_host?: string;
  listen_port?: number;
  /** 可选：Agent 在目标主机上的实际保存路径/文件名 */
  agent_path?: string;
}

export interface StowawaySocksStatus {
  running: boolean;
  listen_addr: string;
  username: string;
  password: string;
}

export interface StowawayForwardEntry {
  index: number;
  listen_addr: string;
  remote_addr: string;
  active_conns: number;
}

export interface StowawayBackwardEntry {
  index: number;
  remote_port: number;
  local_port: number;
  active_conns: number;
}

export interface StowawayNodeStatus {
  socks: StowawaySocksStatus;
  forwards: StowawayForwardEntry[];
  backwards: StowawayBackwardEntry[];
}

export interface StowawayActionResult {
  ok: boolean;
  output: string;
  error?: string;
}

export interface StowawayUploadResult extends StowawayActionResult {
  remote_path?: string;
  size?: number;
}

export interface StowawayConfigPatch {
  listen_host?: string;
  listen_port?: number;
  secret?: string;
  protocol?: StowawayProtocol;
  tls_enable?: boolean;
  domain?: string;
  heartbeat?: boolean;
  advertise_host?: string;
  admin_path?: string;
}
