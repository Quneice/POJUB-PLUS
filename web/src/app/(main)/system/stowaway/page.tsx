"use client";

import type { FormEvent, MouseEvent, ReactNode } from "react";
import { useEffect, useMemo, useRef, useState } from "react";

import { Copy, Download, Network, Play, RefreshCw, Save, Square, X } from "lucide-react";
import { toast } from "sonner";

import StowawayTopologyGraph from "@/components/stowaway/stowaway-topology-graph";
import type {
  StowawayActionResult,
  StowawayAsset,
  StowawayConfig,
  StowawayConfigPatch,
  StowawayHint,
  StowawayHintRequest,
  StowawayNode,
  StowawayNodeStatus,
  StowawayProtocol,
} from "@/lib/stowaway-types";
import { useStowawayStore } from "@/stores/use-stowaway-store";

function pushToast(msg: string, kind?: "info" | "success" | "error") {
  if (kind === "error") toast.error(msg);
  else if (kind === "success") toast.success(msg);
  else toast(msg);
}

// Stowaway 多级代理页面：
// - 页面主体是代理拓扑图，默认只有一个 Admin 节点；
// - 右键 Admin 节点配置并启动/停止 Admin、添加第一层子节点；
// - 左键普通节点：右侧显示节点状态面板（基本信息 + 实时 proxy 服务状态），
//   页面底部切换为该节点的命令行终端（独立保存每个节点的命令回显与历史）；
// - 右键普通节点：添加子节点（选择目标操作系统后生成可复制命令，按需显式下载对应 Agent；
//   支持填写目标机上已有 Agent 的路径生成匹配命令）、
//   配置监听端口、配置代理（SOCKS5 / 正向 / 反向映射）、节点管理、下线节点；
// - 不展示 Admin 控制台原始输出；节点命令行与节点管理弹窗展示 shell 回显，其它操作结果通过轻提示反馈。

const inputClass =
  "mt-0.5 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-800 outline-none focus:border-indigo-500 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100";
const labelClass = "block text-xs text-slate-500 dark:text-slate-400";
const btnClass =
  "inline-flex items-center gap-1.5 rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-600 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800";
const primaryBtnClass =
  "inline-flex items-center gap-1.5 rounded-md bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50";
const dangerBtnClass =
  "inline-flex items-center gap-1.5 rounded-md border border-rose-300 px-3 py-1.5 text-sm text-rose-600 hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-rose-800 dark:text-rose-400 dark:hover:bg-rose-950/40";
const cardClass = "rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const codeClass = "block overflow-x-auto rounded-md bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300";

type ContextMenuState =
  | { kind: "admin"; x: number; y: number }
  | { kind: "node"; node: StowawayNode; x: number; y: number }
  | null;

type DialogState =
  | { kind: "admin-config" }
  | { kind: "add-child"; parent: StowawayNode | null }
  | { kind: "listen"; node: StowawayNode }
  | { kind: "proxy"; node: StowawayNode }
  | { kind: "manage"; node: StowawayNode }
  | null;

function copyText(text: string, push: (msg: string, kind?: "info" | "success" | "error") => void) {
  const clipboard = typeof navigator !== "undefined" ? navigator.clipboard : undefined;
  if (!clipboard || typeof clipboard.writeText !== "function") {
    push("当前环境不支持剪贴板，请手动复制", "error");
    return;
  }
  void clipboard.writeText(text).then(
    () => push("已复制到剪贴板", "success"),
    () => push("复制失败，请手动复制", "error"),
  );
}

interface ModalProps {
  title: string;
  testId?: string;
  wide?: boolean;
  onClose: () => void;
  children: ReactNode;
}

function Modal({ title, testId, wide, onClose, children }: ModalProps) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-label={title}
        data-testid={testId}
        className={`max-h-[90vh] w-full overflow-y-auto rounded-xl border border-slate-200 bg-white p-4 shadow-2xl dark:border-slate-700 dark:bg-slate-900 ${
          wide ? "max-w-2xl" : "max-w-xl"
        }`}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-800 dark:text-slate-100">{title}</h2>
          <button
            type="button"
            aria-label="关闭弹窗"
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>
        <div className="mt-3">{children}</div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Admin 配置弹窗
// ---------------------------------------------------------------------------

function AdminConfigDialog({
  config,
  running,
  busy,
  onSave,
  onStart,
  onStop,
  onClose,
}: {
  config: StowawayConfig | null;
  running: boolean;
  busy: boolean;
  onSave: (patch: StowawayConfigPatch) => Promise<boolean>;
  onStart: (patch: StowawayConfigPatch) => Promise<boolean>;
  onStop: () => Promise<void>;
  onClose: () => void;
}) {
  const [listenHost, setListenHost] = useState(config?.listen_host || "0.0.0.0");
  const [listenPort, setListenPort] = useState(String(config?.listen_port || 10000));
  const [secret, setSecret] = useState(config?.secret || "");
  const [protocol, setProtocol] = useState<StowawayProtocol>((config?.protocol || "tcp") as StowawayProtocol);
  const [tlsEnable, setTlsEnable] = useState(!!config?.tls_enable);
  const [domain, setDomain] = useState(config?.domain || "");
  const [heartbeat, setHeartbeat] = useState(!!config?.heartbeat);
  const [advertiseHost, setAdvertiseHost] = useState(config?.advertise_host || "");
  const [adminPath, setAdminPath] = useState(config?.admin_path || "");

  useEffect(() => {
    if (!config) return;
    setListenHost(config.listen_host || "0.0.0.0");
    setListenPort(String(config.listen_port || 10000));
    setSecret(config.secret || "");
    setProtocol((config.protocol || "tcp") as StowawayProtocol);
    setTlsEnable(!!config.tls_enable);
    setDomain(config.domain || "");
    setHeartbeat(!!config.heartbeat);
    setAdvertiseHost(config.advertise_host || "");
    setAdminPath(config.admin_path || "");
  }, [config]);

  const buildPatch = (): StowawayConfigPatch => ({
    listen_host: listenHost.trim(),
    listen_port: Number(listenPort) || 0,
    secret: secret.trim(),
    protocol,
    tls_enable: tlsEnable,
    domain: domain.trim(),
    heartbeat,
    advertise_host: advertiseHost.trim(),
    admin_path: adminPath.trim(),
  });

  return (
    <Modal
      title={running ? "Admin 配置（运行中）" : "配置并启动 Stowaway Admin"}
      testId="stowaway-admin-dialog"
      onClose={onClose}
    >
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className={labelClass} htmlFor="stowaway-listen-host">
            监听地址
          </label>
          <input
            id="stowaway-listen-host"
            className={inputClass}
            value={listenHost}
            disabled={running}
            onChange={(e) => setListenHost(e.target.value)}
            placeholder="0.0.0.0"
          />
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-listen-port">
            监听端口
          </label>
          <input
            id="stowaway-listen-port"
            className={inputClass}
            value={listenPort}
            disabled={running}
            onChange={(e) => setListenPort(e.target.value)}
            placeholder="10000"
          />
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-secret">
            通信密钥 (-s)
          </label>
          <input
            id="stowaway-secret"
            className={inputClass}
            value={secret}
            disabled={running}
            onChange={(e) => setSecret(e.target.value)}
            placeholder="留空则不加密；仅字母数字 . _ -"
          />
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-advertise-host">
            对外连接地址
          </label>
          <input
            id="stowaway-advertise-host"
            className={inputClass}
            value={advertiseHost}
            disabled={running}
            onChange={(e) => setAdvertiseHost(e.target.value)}
            placeholder="目标机访问本机使用的 IP/域名"
          />
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-protocol">
            下游协议
          </label>
          <select
            id="stowaway-protocol"
            className={inputClass}
            value={protocol}
            disabled={running}
            onChange={(e) => setProtocol(e.target.value as StowawayProtocol)}
          >
            <option value="tcp">TCP（裸流量）</option>
            <option value="http">HTTP</option>
            <option value="ws">WebSocket (WS)</option>
          </select>
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-domain">
            Domain / SNI
          </label>
          <input
            id="stowaway-domain"
            className={inputClass}
            value={domain}
            disabled={running}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="可选，TLS/WS 域名"
          />
        </div>
        <div className="col-span-2">
          <label className={labelClass} htmlFor="stowaway-admin-path">
            Admin 程序路径（可选）
          </label>
          <input
            id="stowaway-admin-path"
            className={inputClass}
            value={adminPath}
            disabled={running}
            onChange={(e) => setAdminPath(e.target.value)}
            placeholder="留空使用内置 Stowaway Admin"
          />
        </div>
      </div>
      <div className="mt-3 flex flex-wrap gap-4 text-sm text-slate-600 dark:text-slate-300">
        <label className="inline-flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={tlsEnable}
            disabled={running}
            onChange={(e) => setTlsEnable(e.target.checked)}
          />
          启用 TLS (--tls-enable)
        </label>
        <label className="inline-flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={heartbeat}
            disabled={running}
            onChange={(e) => setHeartbeat(e.target.checked)}
          />
          心跳保活 (--heartbeat)
        </label>
      </div>
      <div className="mt-4 flex flex-wrap justify-end gap-2">
        <button type="button" className={btnClass} onClick={onClose}>
          关闭
        </button>
        {!running && (
          <button type="button" className={btnClass} disabled={busy} onClick={() => void onSave(buildPatch())}>
            <Save size={14} /> 保存配置
          </button>
        )}
        {running ? (
          <button type="button" className={dangerBtnClass} disabled={busy} onClick={() => void onStop().then(onClose)}>
            <Square size={14} /> 停止 Admin
          </button>
        ) : (
          <button
            type="button"
            className={primaryBtnClass}
            disabled={busy}
            onClick={() => void onStart(buildPatch()).then((ok) => ok && onClose())}
          >
            <Play size={14} /> 启动 Admin
          </button>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 添加子节点弹窗（选择操作系统 → 生成命令；Agent 下载与命令解耦，支持复用已有文件路径）
// ---------------------------------------------------------------------------

function AddChildDialog({
  parent,
  assets,
  initialListenPort,
  nodeHost,
  connectHint,
  connectWarning,
  onListen,
  onHint,
  onDownloadAsset,
  onListened,
  onClose,
}: {
  parent: StowawayNode | null;
  assets: StowawayAsset[];
  initialListenPort: string;
  nodeHost: string;
  connectHint: string;
  connectWarning: string;
  onListen: (nodeId: number, port: string) => Promise<boolean>;
  onHint: (req: StowawayHintRequest) => Promise<StowawayHint | null>;
  onDownloadAsset: (name: string) => Promise<boolean>;
  onListened: (nodeId: number, port: string) => void;
  onClose: () => void;
}) {
  const push = pushToast;
  const [listenPort, setListenPort] = useState(initialListenPort || "10001");
  const [reachHost, setReachHost] = useState(nodeHost || "");
  const [selectedAsset, setSelectedAsset] = useState<string | null>(null);
  const [hint, setHint] = useState<StowawayHint | null>(null);
  const [agentPath, setAgentPath] = useState("");
  const [loadingAsset, setLoadingAsset] = useState<string | null>(null);
  const [hinting, setHinting] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [downloadedAsset, setDownloadedAsset] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);
  const requestSeq = useRef(0);

  const title = parent ? `为节点 #${parent.id} 添加子节点（第 ${parent.layer + 1} 层内网）` : "添加第一层内网节点";
  const runCommand = hint ? hint.background_command || hint.agent_command : "";
  const hintAgentPath = hint?.agent_path ?? "";
  const pathDirty = !!hint && agentPath.trim() !== hintAgentPath;
  const pathPlaceholder =
    hint?.asset_filename && (hint.asset.startsWith("windows") || hint.agent_path?.startsWith(".\\"))
      ? `.\\${hint.asset_filename}`
      : hint?.asset_filename
        ? `./${hint.asset_filename}`
        : "./<agent>";

  const buildHintRequest = (assetName: string, pathOverride: string): StowawayHintRequest => {
    const req: StowawayHintRequest = { asset: assetName };
    const path = pathOverride.trim();
    if (path) req.agent_path = path;
    if (parent) {
      req.node_id = parent.id;
      const portNum = Number(listenPort);
      if (Number.isFinite(portNum) && portNum > 0) req.listen_port = portNum;
      if (reachHost.trim()) req.node_host = reachHost.trim();
    }
    return req;
  };

  const requestHint = async (assetName: string, pathOverride: string): Promise<StowawayHint | null> => {
    const seq = ++requestSeq.current;
    setHinting(true);
    const next = await onHint(buildHintRequest(assetName, pathOverride));
    if (seq !== requestSeq.current) return null;
    setHinting(false);
    if (!next) return null;
    setHint(next);
    setAgentPath(next.agent_path || "");
    return next;
  };

  const handlePickAsset = async (asset: StowawayAsset) => {
    if (loadingAsset || hinting) return;
    setLoadingAsset(asset.name);
    setWarning(null);
    setDownloadedAsset(null);
    if (parent) {
      const port = listenPort.trim();
      if (!port) {
        setWarning("请输入父节点监听端口");
        setLoadingAsset(null);
        return;
      }
      const listenOk = await onListen(parent.id, port);
      if (listenOk) {
        onListened(parent.id, port);
      } else {
        setWarning("开启监听失败，请确认端口可用；仍将生成命令，可修改端口后重新选择系统");
      }
    }
    const nextHint = await requestHint(asset.name, "");
    if (!nextHint) {
      setWarning("生成 Agent 命令失败");
      setLoadingAsset(null);
      return;
    }
    setSelectedAsset(asset.name);
    setLoadingAsset(null);
  };

  const applyAgentPath = async (): Promise<StowawayHint | null> => {
    if (!selectedAsset || !hint) return null;
    const next = await requestHint(selectedAsset, agentPath);
    if (!next) {
      setWarning("生成 Agent 命令失败");
      return null;
    }
    setWarning(null);
    return next;
  };

  const handleCopy = async () => {
    let command = runCommand;
    if (selectedAsset && hint && pathDirty) {
      const next = await applyAgentPath();
      if (next) command = next.background_command || next.agent_command;
    }
    copyText(command, push);
  };

  const handleDownload = async () => {
    if (!hint || downloading) return;
    setDownloading(true);
    const assetName = hint.asset;
    const ok = await onDownloadAsset(assetName);
    setDownloading(false);
    if (ok) {
      setDownloadedAsset(assetName);
      push(`已开始下载 ${assetName}`, "success");
    }
  };

  return (
    <Modal title={title} testId="stowaway-add-child-dialog" wide onClose={onClose}>
      {parent ? (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className={labelClass} htmlFor="stowaway-add-child-port">
              父节点监听端口
            </label>
            <input
              id="stowaway-add-child-port"
              className={inputClass}
              value={listenPort}
              onChange={(e) => setListenPort(e.target.value)}
              placeholder="10001"
            />
          </div>
          <div>
            <label className={labelClass} htmlFor="stowaway-add-child-host">
              父节点可达地址
            </label>
            <input
              id="stowaway-add-child-host"
              className={inputClass}
              value={reachHost}
              onChange={(e) => setReachHost(e.target.value)}
              placeholder="下一层主机可访问的节点 IP/域名"
            />
          </div>
        </div>
      ) : (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          选择目标主机操作系统后生成对应 Agent 的启动命令；需要时再点击「下载对应 Agent」。若目标机上已有 Agent
          文件，直接填写其实际路径并复制命令即可，无需重复下载。
        </p>
      )}

      {connectWarning && (
        <div className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-700 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-300">
          {connectWarning}
        </div>
      )}
      <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        目标主机需能访问：
        <span className="font-mono text-slate-700 dark:text-slate-200">
          {parent ? `${reachHost || parent.host || "<节点IP>"}:${listenPort || "<端口>"}` : connectHint}
        </span>
      </div>

      <div className="mt-3">
        <div className="mb-1 text-xs font-medium text-slate-600 dark:text-slate-300">选择目标操作系统</div>
        {assets.length === 0 ? (
          <p className="text-xs text-slate-400">正在加载 Agent 平台列表…</p>
        ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {assets.map((asset) => {
              const active = selectedAsset === asset.name;
              const loading = loadingAsset === asset.name;
              return (
                <button
                  key={asset.name}
                  type="button"
                  data-testid={`stowaway-os-${asset.name}`}
                  disabled={!!loadingAsset || hinting}
                  onClick={() => void handlePickAsset(asset)}
                  className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-left text-sm transition disabled:cursor-wait disabled:opacity-60 ${
                    active
                      ? "border-indigo-500 bg-indigo-50 text-indigo-700 dark:bg-indigo-950/40 dark:text-indigo-200"
                      : "border-slate-200 bg-slate-50 text-slate-700 hover:border-indigo-300 hover:bg-white dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-200 dark:hover:bg-slate-800"
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <Download size={14} className="shrink-0 text-indigo-500" />
                    <span className="min-w-0">
                      <span className="block truncate font-medium">{asset.label.replace(/ · Agent$/, "")}</span>
                      <span className="block truncate font-mono text-[10px] text-slate-400">{asset.name}</span>
                    </span>
                  </span>
                  {loading && <span className="shrink-0 text-[11px] text-indigo-500">选择中…</span>}
                </button>
              );
            })}
          </div>
        )}
      </div>

      <p className="mt-2 text-[11px] text-slate-400">
        不确定目标架构？在目标主机执行 <code className="font-mono">uname -m</code>：x86_64 → Linux
        x86_64（amd64）；aarch64 → Linux arm64；i686/i386 → Linux x86（32 位）。
        若选择后节点未上线，请检查架构是否匹配，并查看目标上的{" "}
        <code className="font-mono">/tmp/stowaway-agent.log</code>。
      </p>
      {warning && (
        <div className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-700 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-300">
          {warning}
        </div>
      )}

      {hint && (
        <div
          data-testid="stowaway-add-child-result"
          className="mt-4 rounded-lg border border-indigo-200 bg-indigo-50/50 p-3 dark:border-indigo-900 dark:bg-indigo-950/20"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
              对应 Agent：{hint.asset_label}（<span className="font-mono">{hint.asset_filename}</span>）
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="stowaway-download-agent"
                className={btnClass}
                disabled={downloading}
                onClick={() => void handleDownload()}
              >
                <Download size={14} />
                {downloading ? "下载中…" : downloadedAsset === hint.asset ? "重新下载 Agent" : "下载对应 Agent"}
              </button>
              <button type="button" className={btnClass} onClick={() => void handleCopy()}>
                <Copy size={14} /> {pathDirty ? "更新并复制命令" : "复制命令"}
              </button>
            </div>
          </div>
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
            {downloadedAsset === hint.asset
              ? `已开始下载 ${hint.asset_filename}，上传到目标主机后执行下方命令（勿删末尾 & / 重定向）。`
              : `若此前已下载或已上传 ${hint.asset_filename}，无需再次下载，直接复制下方命令即可；命令会按目标机上的实际保存路径生成。`}
          </p>
          <div className="mt-2">
            <label className={labelClass} htmlFor="stowaway-add-child-agent-path">
              目标主机上的 Agent 路径
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="stowaway-add-child-agent-path"
                data-testid="stowaway-add-child-agent-path"
                className={inputClass}
                value={agentPath}
                disabled={hinting}
                onChange={(e) => setAgentPath(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void applyAgentPath();
                  }
                }}
                placeholder={pathPlaceholder}
              />
              <button
                type="button"
                className={btnClass}
                disabled={hinting || !selectedAsset}
                onClick={() => void applyAgentPath()}
              >
                {hinting ? "生成中…" : "更新命令"}
              </button>
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              默认按上传到目标当前目录的 <code className="font-mono">{hint.agent_path || pathPlaceholder}</code>{" "}
              生成；如已保存到其他路径（例如 <code className="font-mono">/tmp/stowaway_agent</code> 或{" "}
              <code className="font-mono">C:\Temp\agent.exe</code>），填写实际路径后点击「更新命令」。
            </p>
          </div>
          {pathDirty && !hinting && (
            <div className="mt-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-700 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-300">
              路径已修改，点击「更新命令」或直接复制命令后生效。
            </div>
          )}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
              后台执行命令（完整执行，勿删末尾 & / 重定向）：
            </span>
            {hinting && <span className="text-[11px] text-indigo-500">正在生成命令…</span>}
          </div>
          <code data-testid="stowaway-add-child-command" className={`${codeClass} mt-2`}>
            {runCommand}
          </code>
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 监听端口配置弹窗
// ---------------------------------------------------------------------------

function ListenDialog({
  node,
  initialPort,
  onListen,
  onListened,
  onClose,
}: {
  node: StowawayNode;
  initialPort: string;
  onListen: (nodeId: number, port: string, mode: number) => Promise<boolean>;
  onListened: (nodeId: number, port: string) => void;
  onClose: () => void;
}) {
  const [mode, setMode] = useState("1");
  const [port, setPort] = useState(initialPort || "10001");
  const [done, setDone] = useState(false);

  const handleListen = async () => {
    if (mode === "1" && !port.trim()) return;
    const ok = await onListen(node.id, mode === "1" ? port.trim() : "", Number(mode));
    if (ok) {
      if (mode === "1") onListened(node.id, port.trim());
      setDone(true);
    }
  };

  return (
    <Modal title={`配置监听端口 · 节点 #${node.id}`} testId="stowaway-listen-dialog" onClose={onClose}>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className={labelClass} htmlFor="stowaway-listen-mode">
            监听模式
          </label>
          <select
            id="stowaway-listen-mode"
            className={inputClass}
            value={mode}
            onChange={(e) => setMode(e.target.value)}
          >
            <option value="1">1 · Normal passive</option>
            <option value="2">2 · IPTables Reuse</option>
            <option value="3">3 · SOReuse</option>
          </select>
        </div>
        <div>
          <label className={labelClass} htmlFor="stowaway-listen-port">
            监听端口
          </label>
          <input
            id="stowaway-listen-port"
            className={inputClass}
            value={port}
            disabled={mode !== "1"}
            onChange={(e) => setPort(e.target.value)}
            placeholder="10001"
          />
        </div>
      </div>
      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        模式 2/3 会使用节点启动时的端口复用配置；监听成功后可在拓扑图节点上右键「添加子节点」选择系统并复制 Agent 命令。
      </p>
      {done && (
        <div className="mt-3 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-300">
          节点 #{node.id} 已开启监听
        </div>
      )}
      <div className="mt-4 flex justify-end gap-2">
        <button type="button" className={btnClass} onClick={onClose}>
          关闭
        </button>
        <button type="button" className={primaryBtnClass} onClick={() => void handleListen()}>
          开启监听
        </button>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 代理配置弹窗（SOCKS5 / 正向 / 反向）
// ---------------------------------------------------------------------------

function ProxyDialog({ node, onClose }: { node: StowawayNode; onClose: () => void }) {
  const push = pushToast;
  const { getNodeStatus, startSocks, stopSocks, startForward, stopForward, startBackward, stopBackward } =
    useStowawayStore();

  const [status, setStatus] = useState<StowawayNodeStatus | null>(null);
  const [socksAddr, setSocksAddr] = useState("127.0.0.1:1080");
  const [socksUser, setSocksUser] = useState("");
  const [socksPass, setSocksPass] = useState("");
  const [forwardPort, setForwardPort] = useState("9000");
  const [forwardRemote, setForwardRemote] = useState("127.0.0.1:22");
  const [backwardRemotePort, setBackwardRemotePort] = useState("9001");
  const [backwardLocalPort, setBackwardLocalPort] = useState("22");

  const loadStatus = async () => {
    const st = await getNodeStatus(node.id);
    setStatus(st);
  };

  useEffect(() => {
    void loadStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [node.id]);

  const finish = async (res: StowawayActionResult, okMsg: string) => {
    if (res.ok) {
      push(okMsg, "success");
      await loadStatus();
    } else {
      push(res.error || "操作失败", "error");
    }
  };

  return (
    <Modal title={`配置代理 · 节点 #${node.id}`} testId="stowaway-proxy-dialog" wide onClose={onClose}>
      <div
        data-testid="stowaway-proxy-status"
        className="rounded-md bg-slate-50 px-3 py-2 text-xs text-slate-600 dark:bg-slate-800/60 dark:text-slate-300"
      >
        {status ? (
          <div className="space-y-1">
            <div>
              SOCKS：
              {status.socks.running
                ? `运行中 ${status.socks.listen_addr}${status.socks.username ? `（认证用户 ${status.socks.username}）` : ""}`
                : "未运行"}
            </div>
            <div>
              正向映射：
              {status.forwards.length === 0
                ? "无"
                : status.forwards.map((f) => `${f.listen_addr} → ${f.remote_addr}`).join("；")}
            </div>
            <div>
              反向映射：
              {status.backwards.length === 0
                ? "无"
                : status.backwards.map((b) => `远程 ${b.remote_port} → 本地 ${b.local_port}`).join("；")}
            </div>
          </div>
        ) : (
          <span>正在读取节点代理状态…</span>
        )}
      </div>

      <div className="mt-4 space-y-4">
        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">SOCKS5 代理</h3>
          <div className="mt-2 grid grid-cols-[1fr_120px_120px] gap-2">
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-socks-addr">
                SOCKS 监听地址
              </label>
              <input
                id="stowaway-proxy-socks-addr"
                className={inputClass}
                value={socksAddr}
                onChange={(e) => setSocksAddr(e.target.value)}
                placeholder="127.0.0.1:1080"
              />
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-socks-user">
                SOCKS 用户名
              </label>
              <input
                id="stowaway-proxy-socks-user"
                className={inputClass}
                value={socksUser}
                onChange={(e) => setSocksUser(e.target.value)}
                placeholder="可选"
              />
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-socks-pass">
                SOCKS 密码
              </label>
              <input
                id="stowaway-proxy-socks-pass"
                className={inputClass}
                value={socksPass}
                onChange={(e) => setSocksPass(e.target.value)}
                placeholder="可选"
              />
            </div>
          </div>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              className={primaryBtnClass}
              onClick={() =>
                void startSocks(node.id, socksAddr.trim(), socksUser, socksPass).then((r) =>
                  finish(r, "SOCKS5 代理已启动"),
                )
              }
            >
              启动 SOCKS
            </button>
            <button
              type="button"
              className={btnClass}
              onClick={() => void stopSocks(node.id).then((r) => finish(r, "SOCKS5 代理已停止"))}
            >
              停止 SOCKS
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">
            正向端口映射（平台主机 → 节点侧目标）
          </h3>
          <div className="mt-2 grid grid-cols-[140px_1fr] gap-2">
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-forward-port">
                本地监听端口
              </label>
              <input
                id="stowaway-proxy-forward-port"
                className={inputClass}
                value={forwardPort}
                onChange={(e) => setForwardPort(e.target.value)}
                placeholder="9000"
              />
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-forward-remote">
                远程目标地址
              </label>
              <input
                id="stowaway-proxy-forward-remote"
                className={inputClass}
                value={forwardRemote}
                onChange={(e) => setForwardRemote(e.target.value)}
                placeholder="127.0.0.1:22"
              />
            </div>
          </div>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              className={primaryBtnClass}
              onClick={() =>
                void startForward(node.id, Number(forwardPort) || 0, forwardRemote.trim()).then((r) =>
                  finish(r, "正向端口映射已启动"),
                )
              }
            >
              启动转发
            </button>
            <button
              type="button"
              className={btnClass}
              onClick={() => void stopForward(node.id).then((r) => finish(r, "正向端口映射已停止"))}
            >
              停止转发
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">
            反向端口映射（节点侧 → 平台主机本地）
          </h3>
          <div className="mt-2 grid grid-cols-2 gap-2">
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-backward-remote">
                远程监听端口
              </label>
              <input
                id="stowaway-proxy-backward-remote"
                className={inputClass}
                value={backwardRemotePort}
                onChange={(e) => setBackwardRemotePort(e.target.value)}
                placeholder="9001"
              />
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-proxy-backward-local">
                本地目标端口
              </label>
              <input
                id="stowaway-proxy-backward-local"
                className={inputClass}
                value={backwardLocalPort}
                onChange={(e) => setBackwardLocalPort(e.target.value)}
                placeholder="22"
              />
            </div>
          </div>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              className={primaryBtnClass}
              onClick={() =>
                void startBackward(node.id, Number(backwardRemotePort) || 0, Number(backwardLocalPort) || 0).then((r) =>
                  finish(r, "反向端口映射已启动"),
                )
              }
            >
              启动反向
            </button>
            <button
              type="button"
              className={btnClass}
              onClick={() => void stopBackward(node.id).then((r) => finish(r, "反向端口映射已停止"))}
            >
              停止反向
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 节点管理弹窗（备注 / 命令执行与回显 / 文件传输）
// ---------------------------------------------------------------------------

function ManageDialog({ node, onClose }: { node: StowawayNode; onClose: () => void }) {
  const push = pushToast;
  const { exec, setMemo, clearMemo, uploadToNode, downloadFromNode, refreshTopology } = useStowawayStore();
  const [memo, setMemoInput] = useState(node.memo || "");
  const [command, setCommand] = useState("");
  const [execLoading, setExecLoading] = useState(false);
  const [execResult, setExecResult] = useState<{ command: string; output: string; error?: string } | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [uploadPath, setUploadPath] = useState("");
  const [downloadPath, setDownloadPath] = useState("");

  const handleSaveMemo = async () => {
    if (!memo.trim()) {
      push("请输入备注内容", "error");
      return;
    }
    const res = await setMemo(node.id, memo.trim());
    if (res.ok) {
      push("备注已保存", "success");
      await refreshTopology();
    } else {
      push(res.error || "保存备注失败", "error");
    }
  };

  const handleClearMemo = async () => {
    const res = await clearMemo(node.id);
    if (res.ok) {
      push("备注已删除", "success");
      setMemoInput("");
      await refreshTopology();
    } else {
      push(res.error || "删除备注失败", "error");
    }
  };

  const handleExec = async (e?: FormEvent) => {
    e?.preventDefault();
    const cmd = command.trim();
    if (!cmd) {
      push("请输入要执行的命令", "error");
      return;
    }
    setExecLoading(true);
    const res = await exec(node.id, cmd);
    setExecLoading(false);
    setExecResult({
      command: cmd,
      output: res.output || "",
      error: res.ok ? undefined : res.error || "命令执行失败",
    });
    if (res.ok) {
      push("命令已执行", "success");
      setCommand("");
    } else {
      push(res.error || "命令执行失败", "error");
    }
  };

  const trimmedUploadPath = uploadPath.trim();
  const uploadPathIsDir = trimmedUploadPath.endsWith("/") || trimmedUploadPath.endsWith("\\");
  const resolvedUploadPath =
    file && trimmedUploadPath && uploadPathIsDir ? `${trimmedUploadPath}${file.name}` : trimmedUploadPath;

  const handleUpload = async () => {
    if (!file) {
      push("请先选择要上传的本地文件", "error");
      return;
    }
    if (!trimmedUploadPath) {
      push("请输入远程保存路径", "error");
      return;
    }
    const targetPath = resolvedUploadPath;
    const res = await uploadToNode(node.id, file, targetPath);
    if (res.ok) {
      push(`文件已上传到 ${res.remote_path ?? targetPath}`, "success");
    } else {
      push(res.error || "上传失败", "error");
    }
  };

  const handleDownload = async () => {
    if (!downloadPath.trim()) {
      push("请输入远程文件路径", "error");
      return;
    }
    const name = await downloadFromNode(node.id, downloadPath.trim());
    if (name) {
      push(`已下载 ${name}`, "success");
    } else {
      push(useStowawayStore.getState().error || "下载失败", "error");
    }
  };

  return (
    <Modal title={`节点管理 · 节点 #${node.id}`} testId="stowaway-manage-dialog" wide onClose={onClose}>
      <div className="text-xs text-slate-500 dark:text-slate-400">
        节点 #{node.id} · {node.layer_label}
        {node.hostname ? ` · ${node.hostname}@${node.user || "?"}` : ""}
        {node.ip ? ` · ${node.ip}` : ""}
      </div>

      <div className="mt-4 space-y-4">
        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">节点备注</h3>
          <div className="mt-2 flex gap-2">
            <input
              aria-label="节点备注"
              className={inputClass}
              value={memo}
              onChange={(e) => setMemoInput(e.target.value)}
              placeholder={node.memo ? `当前备注：${node.memo}` : "添加节点备注"}
            />
            <button type="button" className={btnClass} onClick={() => void handleSaveMemo()}>
              保存备注
            </button>
            <button type="button" className={btnClass} onClick={() => void handleClearMemo()}>
              删除备注
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">命令执行</h3>
          <div className="mt-2 flex gap-2">
            <input
              aria-label="执行命令"
              className={inputClass}
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleExec();
                }
              }}
              placeholder="例如 whoami / ipconfig / uname -a"
            />
            <button type="button" className={primaryBtnClass} disabled={execLoading} onClick={() => void handleExec()}>
              {execLoading ? "执行中…" : "执行"}
            </button>
          </div>
          <div className="mt-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-400">命令回显</span>
              {execResult && (
                <button
                  type="button"
                  className="text-[11px] text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  onClick={() => setExecResult(null)}
                >
                  清空回显
                </button>
              )}
            </div>
            {execLoading ? (
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">正在执行命令，等待目标回显…</div>
            ) : execResult ? (
              <pre
                data-testid="stowaway-exec-output"
                className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
              >
                <span className="text-emerald-400">{`$ ${execResult.command}`}</span>
                {"\n"}
                {execResult.output || (execResult.error ? "" : "(无输出)")}
                {execResult.error ? `\n[错误] ${execResult.error}` : ""}
              </pre>
            ) : (
              <p className="mt-1 text-[11px] text-slate-400">执行命令后将在此显示目标 shell 回显。</p>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">文件上传 / 下载</h3>
          <div className="mt-2 grid gap-2">
            <div>
              <label className={labelClass} htmlFor="stowaway-manage-upload-file">
                选择上传文件
              </label>
              <input
                id="stowaway-manage-upload-file"
                type="file"
                className="mt-1 block w-full text-xs text-slate-600 dark:text-slate-300"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-manage-upload-path">
                远程保存路径
              </label>
              <div className="mt-1 flex gap-2">
                <input
                  id="stowaway-manage-upload-path"
                  className={inputClass}
                  value={uploadPath}
                  onChange={(e) => setUploadPath(e.target.value)}
                  placeholder="如 /tmp/tool、/tmp/（自动拼接文件名）或 C:/Temp/tool.exe"
                />
                <button type="button" className={btnClass} onClick={() => void handleUpload()}>
                  上传文件
                </button>
              </div>
              {file && trimmedUploadPath && uploadPathIsDir && (
                <p data-testid="stowaway-upload-resolved-path" className="mt-1 text-[11px] text-slate-400">
                  将保存为：{resolvedUploadPath}
                </p>
              )}
              <p className="mt-1 text-[11px] text-slate-400">
                填完整文件路径；若填目录（以 / 或 \
                结尾，或目标机上已存在的目录）会自动拼接所选文件名。路径不能包含空格。
              </p>
            </div>
            <div>
              <label className={labelClass} htmlFor="stowaway-manage-download-path">
                远程文件路径
              </label>
              <div className="mt-1 flex gap-2">
                <input
                  id="stowaway-manage-download-path"
                  className={inputClass}
                  value={downloadPath}
                  onChange={(e) => setDownloadPath(e.target.value)}
                  placeholder="远程待下载文件路径（不能含空格）"
                />
                <button type="button" className={btnClass} onClick={() => void handleDownload()}>
                  下载文件
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 选中节点状态面板（基本信息 + 实时 SOCKS/转发/反向服务状态）
// ---------------------------------------------------------------------------

function NodeStatePanel({
  node,
  running,
  refreshKey,
  onClose,
  onOpenProxy,
  onOpenManage,
}: {
  node: StowawayNode;
  running: boolean;
  refreshKey: number;
  onClose: () => void;
  onOpenProxy: () => void;
  onOpenManage: () => void;
}) {
  const getNodeStatus = useStowawayStore((s) => s.getNodeStatus);
  const [status, setStatus] = useState<StowawayNodeStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const kids = node.children ?? [];

  useEffect(() => {
    if (!running || !node.online) {
      setStatus(null);
      setLoading(false);
      setLoadError(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    void getNodeStatus(node.id).then((st) => {
      if (cancelled) return;
      setLoading(false);
      if (st) {
        setStatus(st);
      } else {
        setStatus(null);
        setLoadError(useStowawayStore.getState().error || "读取节点状态失败");
      }
    });
    return () => {
      cancelled = true;
    };
  }, [node.id, node.online, running, refreshKey, tick, getNodeStatus]);

  return (
    <aside
      data-testid="stowaway-node-state-panel"
      className={`${cardClass} flex w-full flex-col xl:w-[340px] xl:shrink-0`}
    >
      <div className="flex items-start justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-800 dark:text-slate-100">节点 #{node.id} 状态</h2>
          <div className="mt-0.5 text-[11px] text-slate-400">{node.layer_label || `第 ${node.layer} 层内网`}</div>
        </div>
        <div className="flex items-center gap-1">
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
              node.online
                ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                : "bg-slate-500/10 text-slate-500 dark:text-slate-400"
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${node.online ? "bg-emerald-500" : "bg-slate-400"}`} />
            {node.online ? "在线" : "离线"}
          </span>
          <button
            type="button"
            aria-label="关闭节点状态"
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            onClick={onClose}
          >
            <X size={14} />
          </button>
        </div>
      </div>

      <div className="mt-3 space-y-1 rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
        <div className="flex justify-between gap-2">
          <span className="shrink-0 text-slate-400">主机</span>
          <span className="truncate font-mono">
            {node.hostname ? `${node.hostname}@${node.user || "?"}` : "未知主机"}
          </span>
        </div>
        <div className="flex justify-between gap-2">
          <span className="shrink-0 text-slate-400">IP</span>
          <span className="truncate font-mono">{node.ip || node.host || "-"}</span>
        </div>
        <div>父节点 {node.parent_id >= 0 ? `节点 #${node.parent_id}` : "Admin"}</div>
        <div>子节点 {kids.length > 0 ? kids.map((c) => `#${c}`).join("、") : "无"}</div>
        <div>备注 {node.memo || "无"}</div>
      </div>

      <div className="mt-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-slate-600 dark:text-slate-300">代理服务状态</h3>
          <button
            type="button"
            className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-indigo-600 disabled:opacity-50 dark:text-slate-400 dark:hover:text-indigo-300"
            disabled={loading || !running || !node.online}
            onClick={() => setTick((t) => t + 1)}
          >
            <RefreshCw size={12} className={loading ? "animate-spin" : ""} /> 刷新节点状态
          </button>
        </div>
        <div
          data-testid="stowaway-node-state-status"
          className="mt-2 rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300"
        >
          {!running || !node.online ? (
            <span>Admin 未运行或节点已离线，无法读取节点状态。</span>
          ) : loading ? (
            <span>正在读取节点状态…</span>
          ) : loadError ? (
            <span className="text-rose-600 dark:text-rose-400">读取节点状态失败：{loadError}</span>
          ) : status ? (
            <div className="space-y-1.5">
              <div>
                <span className="text-slate-400">SOCKS5：</span>
                {status.socks.running
                  ? `运行中 ${status.socks.listen_addr}${
                      status.socks.username ? `（认证用户 ${status.socks.username}）` : ""
                    }`
                  : "未运行"}
              </div>
              <div>
                <span className="text-slate-400">正向映射：</span>
                {status.forwards.length === 0 ? (
                  "无"
                ) : (
                  <ul className="mt-0.5 space-y-0.5">
                    {status.forwards.map((f) => (
                      <li key={f.index} className="font-mono">
                        #{f.index} {f.listen_addr} → {f.remote_addr}（活跃连接 {f.active_conns}）
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <span className="text-slate-400">反向映射：</span>
                {status.backwards.length === 0 ? (
                  "无"
                ) : (
                  <ul className="mt-0.5 space-y-0.5">
                    {status.backwards.map((b) => (
                      <li key={b.index} className="font-mono">
                        #{b.index} 远程 {b.remote_port} → 本地 {b.local_port}（活跃连接 {b.active_conns}）
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          ) : (
            <span>尚未读取节点状态。</span>
          )}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={btnClass} onClick={onOpenProxy}>
          配置代理
        </button>
        <button type="button" className={btnClass} onClick={onOpenManage}>
          节点管理
        </button>
      </div>
    </aside>
  );
}

// ---------------------------------------------------------------------------
// 页面底部节点命令行（随选中节点切换，独立保存每个节点的回显与命令历史）
// ---------------------------------------------------------------------------

function NodeCommandPanel({ node, running }: { node: StowawayNode | null; running: boolean }) {
  const exec = useStowawayStore((s) => s.exec);
  const logs = useStowawayStore((s) => s.nodeLogs);
  const drafts = useStowawayStore((s) => s.nodeDrafts);
  const historyPos = useStowawayStore((s) => s.nodeHistoryPos);
  const setNodeDraft = useStowawayStore((s) => s.setNodeDraft);
  const setNodeHistoryPos = useStowawayStore((s) => s.setNodeHistoryPos);
  const appendNodeLog = useStowawayStore((s) => s.appendNodeLog);
  const updateNodeLog = useStowawayStore((s) => s.updateNodeLog);
  const clearNodeLog = useStowawayStore((s) => s.clearNodeLog);
  const push = pushToast;
  const logRef = useRef<HTMLDivElement | null>(null);

  const nodeId = node?.id ?? null;
  const entries = nodeId != null ? (logs[nodeId] ?? []) : [];
  const draft = nodeId != null ? (drafts[nodeId] ?? "") : "";
  const canRun = !!node && running && node.online;

  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [nodeId, logs]);

  const setDraft = (value: string) => {
    if (nodeId == null) return;
    setNodeDraft(nodeId, value);
    setNodeHistoryPos(nodeId, -1);
  };

  const runCommand = async () => {
    if (!node || nodeId == null) return;
    const cmd = draft.trim();
    if (!cmd) {
      push("请输入要执行的命令", "error");
      return;
    }
    if (!canRun) {
      push("Admin 未运行或节点已离线，无法执行命令", "error");
      return;
    }
    const entryId = appendNodeLog(nodeId, { command: cmd, status: "running", output: "" });
    setNodeDraft(nodeId, "");
    setNodeHistoryPos(nodeId, -1);
    const res = await exec(nodeId, cmd);
    updateNodeLog(nodeId, entryId, {
      status: res.ok ? "done" : "error",
      output: res.output || "",
      error: res.ok ? undefined : res.error || "命令执行失败",
    });
    if (!res.ok) push(res.error || "命令执行失败", "error");
  };

  const browseHistory = (dir: -1 | 1) => {
    if (nodeId == null) return;
    const history = (logs[nodeId] ?? []).map((e) => e.command);
    if (history.length === 0) return;
    const cur = historyPos[nodeId] ?? -1;
    let next = cur;
    if (dir === -1) {
      next = cur < 0 ? history.length - 1 : Math.max(0, cur - 1);
    } else {
      if (cur < 0) return;
      next = cur + 1 >= history.length ? -1 : cur + 1;
    }
    setNodeHistoryPos(nodeId, next);
    setNodeDraft(nodeId, next < 0 ? "" : (history[next] ?? ""));
  };

  const clearLog = () => {
    if (nodeId == null) return;
    clearNodeLog(nodeId);
  };

  if (!node) {
    return (
      <section data-testid="stowaway-command-panel" className={cardClass}>
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-700 dark:text-slate-200">节点命令行</h2>
          <span className="text-xs text-slate-400">未选择节点</span>
        </div>
        <div className="mt-2 rounded-lg border border-dashed border-slate-300 px-3 py-6 text-center text-xs text-slate-400 dark:border-slate-700">
          点击拓扑图中的节点后，在此显示该节点的命令行。
        </div>
      </section>
    );
  }

  return (
    <section data-testid="stowaway-command-panel" className={cardClass}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold text-slate-700 dark:text-slate-200">节点 #{node.id} 命令行</h2>
          <span className="text-xs text-slate-400">
            {node.layer_label} · {node.hostname ? `${node.hostname}@${node.user || "?"}` : "未知主机"} ·{" "}
            {node.ip || node.host || "-"}
          </span>
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
              node.online
                ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                : "bg-slate-500/10 text-slate-500 dark:text-slate-400"
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${node.online ? "bg-emerald-500" : "bg-slate-400"}`} />
            {node.online ? "在线" : "离线"}
          </span>
        </div>
        <button type="button" className={btnClass} disabled={entries.length === 0} onClick={clearLog}>
          清空命令行
        </button>
      </div>

      <div
        ref={logRef}
        data-testid="stowaway-command-log"
        className="mt-2 h-64 overflow-y-auto rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
      >
        {entries.length === 0 ? (
          <div className="text-slate-500">尚未执行命令。输入命令后按 Enter 或点击「运行命令」。</div>
        ) : (
          <div className="space-y-2">
            {entries.map((entry) => (
              <div key={entry.id}>
                <div className="break-all">
                  <span className="text-emerald-400">(node {node.id}) $ </span>
                  <span className="text-slate-100">{entry.command}</span>
                </div>
                {entry.status === "running" ? (
                  <div className="pl-2 text-slate-400">执行中，等待目标回显…</div>
                ) : (
                  <>
                    {entry.output && (
                      <pre className="whitespace-pre-wrap break-all pl-2 text-slate-200">{entry.output}</pre>
                    )}
                    {entry.error && (
                      <div className="whitespace-pre-wrap break-all pl-2 text-rose-400">[错误] {entry.error}</div>
                    )}
                    {!entry.output && !entry.error && entry.status === "done" && (
                      <div className="pl-2 text-slate-500">(无输出)</div>
                    )}
                  </>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="mt-2 flex items-center gap-2">
        <span className="shrink-0 font-mono text-xs text-slate-500 dark:text-slate-400">(node {node.id}) $</span>
        <input
          data-testid="stowaway-command-input"
          aria-label="节点命令行输入"
          className="flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-sm text-slate-800 outline-none focus:border-indigo-500 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          value={draft}
          disabled={!canRun}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              void runCommand();
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              browseHistory(-1);
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              browseHistory(1);
            }
          }}
          placeholder={
            !running
              ? "Admin 未运行，无法执行命令"
              : !node.online
                ? "节点已离线，无法执行命令"
                : "输入要执行的命令，Enter 执行，↑/↓ 浏览历史"
          }
        />
        <button type="button" className={primaryBtnClass} disabled={!canRun} onClick={() => void runCommand()}>
          运行命令
        </button>
      </div>
      {node.memo && <div className="mt-1 text-[11px] text-amber-600 dark:text-amber-400">备注：{node.memo}</div>}
    </section>
  );
}

// ---------------------------------------------------------------------------
// 页面
// ---------------------------------------------------------------------------

export default function StowawayPage() {
  const push = pushToast;
  const {
    status,
    assets,
    busy,
    error,
    load,
    refreshStatus,
    saveSettings,
    start,
    stop,
    refreshTopology,
    loadHint,
    listen,
    shutdownNode,
    downloadAsset,
    selectedNodeId,
    setSelectedNodeId,
    listeningPorts,
    setListeningPort,
  } = useStowawayStore();

  const running = !!status?.running;
  const nodes = status?.nodes ?? [];
  const agentAssets = useMemo(() => {
    const priority = [
      "linux_x64_agent",
      "windows_x64_agent.exe",
      "linux_x86_agent",
      "windows_x86_agent.exe",
      "linux_arm64_agent",
      "freebsd_x86_agent",
      "freebsd_arm_agent",
    ];
    const rank = (name: string) => {
      const i = priority.indexOf(name);
      return i < 0 ? 99 : i;
    };
    return assets
      .filter((a) => a.role === "agent")
      .sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
  }, [assets]);

  const [menu, setMenu] = useState<ContextMenuState>(null);
  const [dialog, setDialog] = useState<DialogState>(null);
  const [nodeStatusRefreshKey, setNodeStatusRefreshKey] = useState(0);
  const selectedNode = useMemo(
    () => (selectedNodeId != null ? (nodes.find((n) => n.id === selectedNodeId) ?? null) : null),
    [nodes, selectedNodeId],
  );

  const handleDialogClose = () => {
    if (dialog?.kind === "proxy" || dialog?.kind === "manage") {
      setNodeStatusRefreshKey((k) => k + 1);
    }
    setDialog(null);
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => {
      void refreshStatus();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [running, refreshStatus]);

  useEffect(() => {
    if (selectedNodeId != null && status && !nodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(null);
    }
  }, [nodes, selectedNodeId, status]);

  const menuPosition = (e: MouseEvent): { x: number; y: number } => {
    const winW = typeof window !== "undefined" ? window.innerWidth || 1280 : 1280;
    const winH = typeof window !== "undefined" ? window.innerHeight || 800 : 800;
    const x = Math.min(Math.max(8, e.clientX || 0), Math.max(8, winW - 220));
    const y = Math.min(Math.max(8, e.clientY || 0), Math.max(8, winH - 320));
    return { x, y };
  };

  const handleSaveSettings = async (patch: StowawayConfigPatch): Promise<boolean> => {
    const ok = await saveSettings(patch);
    if (ok) push("Stowaway 配置已保存", "success");
    else push(useStowawayStore.getState().error || "保存配置失败", "error");
    return ok;
  };

  const handleStartAdmin = async (patch: StowawayConfigPatch): Promise<boolean> => {
    const saved = await saveSettings(patch);
    if (!saved) {
      push(useStowawayStore.getState().error || "保存配置失败", "error");
      return false;
    }
    const ok = await start();
    if (ok) push("Stowaway Admin 已启动", "success");
    else push(useStowawayStore.getState().error || "启动 Stowaway Admin 失败", "error");
    return ok;
  };

  const handleStopAdmin = async () => {
    const ok = await stop();
    if (ok) {
      push("Stowaway Admin 已停止", "success");
      setSelectedNodeId(null);
    } else {
      push(useStowawayStore.getState().error || "停止 Stowaway Admin 失败", "error");
    }
  };

  const handleNodeListen = async (nodeId: number, port: string, mode = 1): Promise<boolean> => {
    const res = await listen(nodeId, mode, port);
    if (res.ok) {
      push(
        mode === 1 ? `节点 #${nodeId} 已在端口 ${port} 开始监听` : `节点 #${nodeId} 已开启监听（模式 ${mode}）`,
        "success",
      );
      return true;
    }
    push(res.error || "开启监听失败", "error");
    return false;
  };

  const handleHint = async (req: StowawayHintRequest): Promise<StowawayHint | null> => {
    const hint = await loadHint(req);
    if (!hint) push(useStowawayStore.getState().error || "生成 Agent 命令失败", "error");
    return hint;
  };

  const handleDownloadAsset = async (name: string): Promise<boolean> => {
    const ok = await downloadAsset(name);
    if (!ok) push(useStowawayStore.getState().error || "下载 Agent 失败", "error");
    return ok;
  };

  const handleShutdownNode = async (node: StowawayNode) => {
    const res = await shutdownNode(node.id);
    if (res.ok) {
      push(`节点 #${node.id} 已下线`, "success");
      setSelectedNodeId(selectedNodeId === node.id ? null : selectedNodeId);
      await refreshTopology();
    } else {
      push(res.error || "节点下线失败", "error");
    }
  };

  const menuItems: Array<{ label: string; onSelect: () => void; danger?: boolean } | { separator: true }> = [];
  if (menu?.kind === "admin") {
    menuItems.push({
      label: running ? "配置 Admin" : "配置并启动 Admin",
      onSelect: () => setDialog({ kind: "admin-config" }),
    });
    if (running) {
      menuItems.push({
        label: "添加子节点",
        onSelect: () => setDialog({ kind: "add-child", parent: null }),
      });
    }
    menuItems.push({ separator: true });
    if (running) {
      menuItems.push({
        label: "停止 Admin",
        danger: true,
        onSelect: () => void handleStopAdmin(),
      });
    }
    menuItems.push({
      label: "刷新拓扑",
      onSelect: () => void refreshTopology(),
    });
  } else if (menu?.kind === "node") {
    const node = menu.node;
    menuItems.push(
      { label: "查看状态", onSelect: () => setSelectedNodeId(node.id) },
      { label: "添加子节点", onSelect: () => setDialog({ kind: "add-child", parent: node }) },
      { label: "配置监听端口", onSelect: () => setDialog({ kind: "listen", node }) },
      { label: "配置代理", onSelect: () => setDialog({ kind: "proxy", node }) },
      { label: "节点管理", onSelect: () => setDialog({ kind: "manage", node }) },
      { separator: true },
      { label: "下线节点", danger: true, onSelect: () => void handleShutdownNode(node) },
    );
  }

  const dialogNode =
    dialog && (dialog.kind === "listen" || dialog.kind === "proxy" || dialog.kind === "manage") ? dialog.node : null;

  const adminConnectHost = status?.connect_host || "127.0.0.1";
  const adminConnectPort = status?.config.listen_port || 10000;
  const adminConnectHint = `${adminConnectHost}:${adminConnectPort}`;
  const adminListenHost = status?.config.listen_host || "0.0.0.0";
  const isLoopbackHost = (h: string) => {
    const v = h.trim().toLowerCase();
    return v === "127.0.0.1" || v === "localhost" || v === "::1";
  };
  let adminConnectWarning = "";
  if (adminListenHost !== "0.0.0.0" && adminListenHost !== "::" && isLoopbackHost(adminListenHost)) {
    adminConnectWarning = `Admin 当前仅监听回环地址 ${adminListenHost}，目标主机无法连接；请在 Admin 配置中把监听地址改为 0.0.0.0 并重启 Admin。`;
  } else if (isLoopbackHost(adminConnectHost)) {
    adminConnectWarning =
      "对外连接地址为回环地址，目标主机无法连接；请在 Admin 配置中填写目标可达的本机 IP/域名并重启 Admin。";
  }

  return (
    <div className="mx-auto max-w-[1680px] space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-800 dark:text-slate-100">
            <Network size={20} className="text-indigo-500" /> Stowaway 多级代理
          </h1>
          <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
            右键 Admin 节点配置并启动；右键节点添加子节点、配置监听端口与代理。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ${
              running
                ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                : "bg-slate-500/10 text-slate-500 dark:text-slate-400"
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${running ? "bg-emerald-500" : "bg-slate-400"}`} />
            {running ? `Admin 运行中 · PID ${status?.pid ?? "-"}` : "Admin 未启动"}
          </span>
          <button type="button" className={btnClass} onClick={() => void refreshTopology()}>
            <RefreshCw size={14} /> 刷新拓扑
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/30 dark:text-rose-300">
          {error}
        </div>
      )}
      {!error && status?.error && (
        <div
          data-testid="stowaway-status-error"
          role="alert"
          className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-300"
        >
          {status.error}
        </div>
      )}

      <div className="flex flex-col gap-4 xl:flex-row">
        <section
          className={`${cardClass} flex min-h-[420px] min-w-0 flex-1 flex-col`}
          data-testid="stowaway-node-graph"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-700 dark:text-slate-200">代理拓扑图</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {running
                  ? "左键点击节点查看状态与代理服务，右键打开操作菜单；新节点上线后会自动出现在拓扑图中。"
                  : "当前仅显示 Admin 节点，右键该节点可配置并启动。"}
              </p>
            </div>
            <span className="text-xs text-slate-400">
              {status?.listen_addr || "0.0.0.0:10000"} · 在线节点 {nodes.length} 个
            </span>
          </div>
          <div className="mt-3 flex-1">
            <StowawayTopologyGraph
              nodes={nodes}
              selectedId={selectedNodeId}
              onSelect={setSelectedNodeId}
              onAdminContextMenu={(e) => {
                setSelectedNodeId(null);
                const pos = menuPosition(e);
                setMenu({ kind: "admin", ...pos });
              }}
              onNodeContextMenu={(node, e) => {
                const pos = menuPosition(e);
                setMenu({ kind: "node", node, ...pos });
              }}
              listenAddr={status?.listen_addr || "0.0.0.0:10000"}
              running={running}
            />
          </div>
        </section>

        {selectedNode && (
          <NodeStatePanel
            node={selectedNode}
            running={running}
            refreshKey={nodeStatusRefreshKey}
            onClose={() => setSelectedNodeId(null)}
            onOpenProxy={() => setDialog({ kind: "proxy", node: selectedNode })}
            onOpenManage={() => setDialog({ kind: "manage", node: selectedNode })}
          />
        )}
      </div>

      <NodeCommandPanel node={selectedNode} running={running} />

      {menu && (
        <>
          <div
            className="fixed inset-0 z-40"
            data-testid="stowaway-context-backdrop"
            onClick={() => setMenu(null)}
            onContextMenu={(e) => {
              e.preventDefault();
              setMenu(null);
            }}
          />
          <div
            role="menu"
            data-testid="stowaway-context-menu"
            className="fixed z-50 min-w-[190px] rounded-lg border border-slate-200 bg-white p-1 shadow-xl dark:border-slate-700 dark:bg-slate-900"
            style={{ left: menu.x, top: menu.y }}
          >
            {menuItems.map((item, idx) =>
              "separator" in item ? (
                <div key={`sep-${idx}`} className="my-1 h-px bg-slate-200 dark:bg-slate-700" />
              ) : (
                <button
                  key={item.label}
                  type="button"
                  role="menuitem"
                  className={`block w-full rounded px-3 py-1.5 text-left text-sm transition ${
                    item.danger
                      ? "text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/40"
                      : "text-slate-700 hover:bg-indigo-50 hover:text-indigo-700 dark:text-slate-200 dark:hover:bg-slate-800"
                  }`}
                  onClick={() => {
                    setMenu(null);
                    item.onSelect();
                  }}
                >
                  {item.label}
                </button>
              ),
            )}
          </div>
        </>
      )}

      {dialog?.kind === "admin-config" && (
        <AdminConfigDialog
          config={status?.config ?? null}
          running={running}
          busy={busy}
          onSave={handleSaveSettings}
          onStart={handleStartAdmin}
          onStop={handleStopAdmin}
          onClose={handleDialogClose}
        />
      )}

      {dialog?.kind === "add-child" && (
        <AddChildDialog
          parent={dialog.parent}
          assets={agentAssets}
          initialListenPort={dialog.parent ? listeningPorts[dialog.parent.id] || "10001" : ""}
          nodeHost={dialog.parent?.host || ""}
          connectHint={adminConnectHint}
          connectWarning={dialog.parent ? "" : adminConnectWarning}
          onListen={(nodeId, port) => handleNodeListen(nodeId, port, 1)}
          onHint={handleHint}
          onDownloadAsset={handleDownloadAsset}
          onListened={(nodeId, port) => setListeningPort(nodeId, port)}
          onClose={handleDialogClose}
        />
      )}

      {dialog?.kind === "listen" && dialogNode && (
        <ListenDialog
          node={dialogNode}
          initialPort={listeningPorts[dialogNode.id] || "10001"}
          onListen={(nodeId, port, mode) => handleNodeListen(nodeId, port, mode)}
          onListened={(nodeId, port) => setListeningPort(nodeId, port)}
          onClose={handleDialogClose}
        />
      )}

      {dialog?.kind === "proxy" && dialogNode && <ProxyDialog node={dialogNode} onClose={handleDialogClose} />}

      {dialog?.kind === "manage" && dialogNode && <ManageDialog node={dialogNode} onClose={handleDialogClose} />}
    </div>
  );
}
