import type { MouseEvent } from "react";
import { useMemo, useState } from "react";

import { Network } from "lucide-react";

import {
  layoutStowawayTopology,
  TOPO_ADMIN_H,
  TOPO_ADMIN_W,
  TOPO_NODE_H,
  TOPO_NODE_W,
} from "@/lib/stowaway-topology-layout";
import type { StowawayNode } from "@/lib/stowaway-types";

interface Props {
  nodes: StowawayNode[];
  selectedId: number | null;
  onSelect: (id: number) => void;
  onAdminContextMenu?: (e: MouseEvent) => void;
  onNodeContextMenu?: (node: StowawayNode, e: MouseEvent) => void;
  listenAddr?: string;
  running?: boolean;
}

const LAYER_BADGE_CLASSES = [
  "bg-indigo-600/10 text-indigo-600 dark:text-indigo-300",
  "bg-violet-600/10 text-violet-600 dark:text-violet-300",
  "bg-cyan-600/10 text-cyan-600 dark:text-cyan-300",
  "bg-emerald-600/10 text-emerald-600 dark:text-emerald-300",
  "bg-amber-600/10 text-amber-700 dark:text-amber-300",
  "bg-rose-600/10 text-rose-600 dark:text-rose-300",
];

function layerBadgeClass(layer: number): string {
  return LAYER_BADGE_CLASSES[Math.max(0, layer - 1) % LAYER_BADGE_CLASSES.length];
}

/** Stowaway 节点拓扑图：按内网层级从左到右分列，SVG 连线 + HTML 节点卡片（右键打开操作菜单）。 */
export default function StowawayTopologyGraph({
  nodes,
  selectedId,
  onSelect,
  onAdminContextMenu,
  onNodeContextMenu,
  listenAddr,
  running,
}: Props) {
  const layout = useMemo(() => layoutStowawayTopology(nodes), [nodes]);
  const [zoom, setZoom] = useState(1);
  const MIN_ZOOM = 0.6;
  const MAX_ZOOM = 1.6;
  const ZOOM_STEP = 0.1;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-2 w-2 rounded-full bg-emerald-500" /> 在线节点
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-2 w-2 rounded-full bg-slate-400" /> 离线
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-0.5 w-4 rounded bg-indigo-500" /> 选中节点链路
          </span>
          <span>左键节点查看状态；右键节点打开菜单：添加子节点 / 监听 / 代理 / 节点管理</span>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            aria-label="缩小拓扑图"
            className="h-6 w-6 rounded border border-slate-200 text-xs leading-none text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            onClick={() => setZoom((z) => Math.max(MIN_ZOOM, Math.round((z - ZOOM_STEP) * 10) / 10))}
          >
            −
          </button>
          <span data-testid="stowaway-topology-zoom" className="w-10 text-center font-mono">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            aria-label="放大拓扑图"
            className="h-6 w-6 rounded border border-slate-200 text-xs leading-none text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            onClick={() => setZoom((z) => Math.min(MAX_ZOOM, Math.round((z + ZOOM_STEP) * 10) / 10))}
          >
            ＋
          </button>
          <button
            type="button"
            className="ml-1 rounded border border-slate-200 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            onClick={() => setZoom(1)}
          >
            重置
          </button>
        </div>
      </div>

      <div
        data-testid="stowaway-topology"
        className="relative min-h-[320px] overflow-auto rounded-xl border border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/40"
        style={{
          backgroundImage: "radial-gradient(circle, rgba(148,163,184,0.35) 1px, transparent 1px)",
          backgroundSize: "18px 18px",
        }}
      >
        <div style={{ width: layout.width * zoom, height: layout.height * zoom }}>
          <div
            className="relative"
            style={{
              width: layout.width,
              height: layout.height,
              transform: `scale(${zoom})`,
              transformOrigin: "top left",
            }}
          >
            <svg
              width={layout.width}
              height={layout.height}
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              className="pointer-events-none absolute inset-0"
              aria-hidden="true"
            >
              <defs>
                <marker
                  id="stowaway-arrow"
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-slate-400 dark:fill-slate-500" />
                </marker>
                <marker
                  id="stowaway-arrow-active"
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-indigo-500" />
                </marker>
              </defs>
              {layout.headers.map((h) => (
                <g key={`header-${h.layer}`}>
                  <rect
                    x={h.x}
                    y={h.y - 16}
                    width={h.width}
                    height={20}
                    rx={10}
                    className="fill-slate-100 dark:fill-slate-800"
                  />
                  <text
                    x={h.x + h.width / 2}
                    y={h.y - 2}
                    textAnchor="middle"
                    fontSize={11}
                    fontWeight={500}
                    className="fill-slate-500 dark:fill-slate-300"
                  >
                    {h.label}
                  </text>
                </g>
              ))}
              {layout.edges.map((edge) => {
                const active =
                  selectedId != null && (edge.from === String(selectedId) || edge.to === String(selectedId));
                return (
                  <path
                    key={edge.id}
                    data-testid={`stowaway-edge-${edge.from}-${edge.to}`}
                    d={edge.path}
                    fill="none"
                    strokeWidth={active ? 2.4 : 1.6}
                    markerEnd={active ? "url(#stowaway-arrow-active)" : "url(#stowaway-arrow)"}
                    className={active ? "stroke-indigo-500" : "stroke-slate-300 dark:stroke-slate-600"}
                  />
                );
              })}
            </svg>

            {/* Admin 根节点（默认唯一节点） */}
            <div
              data-testid="stowaway-topology-admin"
              title="右键 Admin 节点：配置并启动 / 添加子节点 / 停止 Admin / 刷新拓扑"
              onContextMenu={(e) => {
                e.preventDefault();
                e.stopPropagation();
                onAdminContextMenu?.(e);
              }}
              className="absolute z-10 box-border cursor-context-menu rounded-xl border-2 border-indigo-400 bg-gradient-to-br from-indigo-600 to-violet-600 p-3 text-white shadow-md"
              style={{
                left: layout.admin.x,
                top: layout.admin.y,
                width: TOPO_ADMIN_W,
                height: TOPO_ADMIN_H,
              }}
            >
              <div className="flex items-center gap-1.5 text-sm font-semibold">
                <Network size={14} />
                <span className="truncate">Admin（项目主机）</span>
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-indigo-100">{listenAddr || "-"}</div>
              <div className="mt-1 flex items-center gap-1.5 text-[11px] text-indigo-100">
                <span
                  className={`inline-block h-1.5 w-1.5 rounded-full ${running ? "bg-emerald-300" : "bg-slate-300"}`}
                />
                {running ? "运行中" : "未启动"} · 在线节点 {nodes.length} 个
              </div>
              <div className="mt-1 text-[10px] text-indigo-200/90">
                右键{!running ? "配置并启动" : "管理 / 添加子节点"}
              </div>
            </div>

            {/* 节点卡片 */}
            {layout.nodes.map(({ node, layer, x, y }) => {
              const selected = selectedId === node.id;
              const kids = node.children?.length ?? 0;
              return (
                <div
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  data-testid={`stowaway-node-${node.id}`}
                  data-layer={layer}
                  title={`节点 #${node.id} · ${node.layer_label || `第 ${layer} 层内网`}（左键选中，右键打开操作菜单）`}
                  onClick={() => onSelect(node.id)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    onSelect(node.id);
                    onNodeContextMenu?.(node, e);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelect(node.id);
                    }
                  }}
                  style={{ left: x, top: y, width: TOPO_NODE_W, height: TOPO_NODE_H }}
                  className={`absolute z-10 box-border cursor-context-menu rounded-xl border-2 p-2.5 text-left shadow-sm outline-none transition hover:-translate-y-0.5 hover:shadow-md focus-visible:ring-2 focus-visible:ring-indigo-400 ${
                    selected
                      ? "border-indigo-500 bg-indigo-50 shadow-md ring-2 ring-indigo-500/30 dark:bg-indigo-950/50"
                      : "border-slate-200 bg-white hover:border-indigo-300 dark:border-slate-700 dark:bg-slate-900"
                  } ${node.online ? "" : "opacity-70"}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex min-w-0 items-center gap-1.5 text-sm font-semibold text-slate-800 dark:text-slate-100">
                      <span
                        className={`inline-block h-2 w-2 shrink-0 rounded-full ${node.online ? "bg-emerald-500" : "bg-slate-400"}`}
                        aria-label={node.online ? "在线" : "离线"}
                      />
                      <span className="truncate">节点 #{node.id}</span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-medium ${layerBadgeClass(layer)}`}
                    >
                      {node.layer_label || `第 ${layer} 层内网`}
                    </span>
                  </div>
                  <div className="mt-1 truncate text-[11px] text-slate-500 dark:text-slate-400">
                    {node.hostname ? `${node.hostname}@${node.user || "?"}` : "未知主机"}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {node.ip || node.host || "-"}
                  </div>
                  <div className="mt-0.5 min-h-[14px] truncate text-[10px] text-amber-600 dark:text-amber-400">
                    {node.memo ? `备注：${node.memo}` : ""}
                  </div>
                  <div className="absolute bottom-2 left-2.5 right-2.5 flex items-center justify-between gap-1 text-[10px] text-slate-400">
                    <span>{kids > 0 ? `子节点 ${kids}` : ""}</span>
                    <span className="truncate">左键状态 · 右键操作</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
