// lib/stowawayTopologyLayout.ts — Stowaway 节点拓扑图的确定性布局。
// 按内网层数从左到右分列：Admin（第 0 层）→ 第 1 层内网 → 第 2 层内网 …，
// 同层节点纵向排列，父→子用三次贝塞尔曲线连接。纯函数，便于测试与稳定重绘。
import type { StowawayNode } from "./stowaway-types";

export const TOPO_NODE_W = 238;
export const TOPO_NODE_H = 126;
export const TOPO_ADMIN_W = 216;
export const TOPO_ADMIN_H = 96;
export const TOPO_GAP_X = 86;
export const TOPO_GAP_Y = 20;
export const TOPO_PAD_X = 28;
export const TOPO_HEADER_H = 48;
export const TOPO_PAD_BOTTOM = 28;

export interface TopologyPoint {
  x: number;
  y: number;
}

export interface TopologyNodePosition {
  node: StowawayNode;
  layer: number;
  x: number;
  y: number;
}

export interface TopologyEdge {
  id: string;
  from: string;
  to: string;
  path: string;
  layer: number;
}

export interface TopologyLayerHeader {
  layer: number;
  label: string;
  x: number;
  y: number;
  width: number;
}

export interface StowawayTopologyLayout {
  width: number;
  height: number;
  admin: TopologyPoint;
  adminLayerLabel: string;
  nodes: TopologyNodePosition[];
  edges: TopologyEdge[];
  headers: TopologyLayerHeader[];
}

export const TOPOLOGY_ADMIN_ID = "admin";

/** 计算每个节点所处内网层数（直接连接 Admin 为第 1 层，子节点依次 +1）。 */
function resolveLayers(nodes: StowawayNode[]): Map<number, number> {
  const byId = new Map<number, StowawayNode>();
  for (const n of nodes) byId.set(n.id, n);
  const layers = new Map<number, number>();
  const visiting = new Set<number>();

  const resolve = (id: number): number => {
    const cached = layers.get(id);
    if (cached != null) return cached;
    const n = byId.get(id);
    if (!n) return 1;
    if (visiting.has(id)) {
      // 环：回退到后端层级或第 1 层，保证布局终止。
      return Math.max(1, n.layer || 1);
    }
    visiting.add(id);
    let layer = 1;
    if (n.parent_id >= 0 && n.parent_id !== n.id && byId.has(n.parent_id)) {
      layer = resolve(n.parent_id) + 1;
    } else if (n.layer > 0) {
      layer = Math.max(1, n.layer);
    }
    visiting.delete(id);
    layers.set(id, layer);
    return layer;
  };

  for (const n of nodes) resolve(n.id);
  return layers;
}

function edgePath(x1: number, y1: number, x2: number, y2: number): string {
  const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

export function layoutStowawayTopology(nodes: StowawayNode[]): StowawayTopologyLayout {
  const sorted = [...nodes].sort((a, b) => a.id - b.id);
  const layerOf = resolveLayers(sorted);
  const byId = new Map<number, StowawayNode>();
  for (const n of sorted) byId.set(n.id, n);

  const layerGroups = new Map<number, StowawayNode[]>();
  let maxLayer = 0;
  for (const n of sorted) {
    const layer = layerOf.get(n.id) ?? 1;
    if (layer > maxLayer) maxLayer = layer;
    const arr = layerGroups.get(layer);
    if (arr) arr.push(n);
    else layerGroups.set(layer, [n]);
  }

  const maxLayerCount = Math.max(1, ...Array.from(layerGroups.values()).map((arr) => arr.length));
  const contentHeight = maxLayerCount * TOPO_NODE_H + (maxLayerCount - 1) * TOPO_GAP_Y;
  const contentTop = TOPO_HEADER_H;
  const colWidth = TOPO_NODE_W;
  const columnX = (layer: number): number => TOPO_PAD_X + layer * (colWidth + TOPO_GAP_X);

  const adminX = columnX(0);
  const adminY = contentTop + (contentHeight - TOPO_ADMIN_H) / 2;

  const positioned: TopologyNodePosition[] = [];
  for (const n of sorted) {
    const layer = layerOf.get(n.id) ?? 1;
    const group = layerGroups.get(layer) ?? [n];
    const index = group.findIndex((item) => item.id === n.id);
    const layerHeight = group.length * TOPO_NODE_H + Math.max(0, group.length - 1) * TOPO_GAP_Y;
    const startY = contentTop + (contentHeight - layerHeight) / 2;
    positioned.push({
      node: n,
      layer,
      x: columnX(layer),
      y: startY + Math.max(0, index) * (TOPO_NODE_H + TOPO_GAP_Y),
    });
  }
  const posById = new Map<number, TopologyNodePosition>();
  for (const p of positioned) posById.set(p.node.id, p);

  const edges: TopologyEdge[] = [];
  const seen = new Set<string>();
  for (const p of positioned) {
    const parentId = p.node.parent_id;
    const hasParent = parentId >= 0 && parentId !== p.node.id && posById.has(parentId);
    let from = TOPOLOGY_ADMIN_ID;
    let x1 = adminX + TOPO_ADMIN_W;
    let y1 = adminY + TOPO_ADMIN_H / 2;
    let layerEdge = 1;
    if (hasParent) {
      const parentPos = posById.get(parentId)!;
      from = String(parentId);
      x1 = parentPos.x + TOPO_NODE_W;
      y1 = parentPos.y + TOPO_NODE_H / 2;
      layerEdge = parentPos.layer + 1;
    }
    const to = String(p.node.id);
    const id = `${from}->${to}`;
    if (from === to || seen.has(id)) continue;
    seen.add(id);
    edges.push({
      id,
      from,
      to,
      layer: layerEdge,
      path: edgePath(x1, y1, p.x, p.y + TOPO_NODE_H / 2),
    });
  }

  // 层级列标题（仅渲染实际存在的层）。
  const headers: TopologyLayerHeader[] = [
    {
      layer: 0,
      label: "Admin（项目主机）",
      x: columnX(0),
      y: contentTop - 26,
      width: TOPO_ADMIN_W,
    },
  ];
  const presentLayers = Array.from(layerGroups.keys()).sort((a, b) => a - b);
  for (const layer of presentLayers) {
    const sample = layerGroups.get(layer)?.[0];
    headers.push({
      layer,
      label: sample?.layer_label || `第 ${layer} 层内网`,
      x: columnX(layer),
      y: contentTop - 26,
      width: TOPO_NODE_W,
    });
  }

  const columns = Math.max(1, maxLayer + 1);
  const width = TOPO_PAD_X * 2 + columns * colWidth + Math.max(0, columns - 1) * TOPO_GAP_X;
  const height = contentTop + contentHeight + TOPO_PAD_BOTTOM;

  return {
    width,
    height,
    admin: { x: adminX, y: adminY },
    adminLayerLabel: "Admin（项目主机）",
    nodes: positioned,
    edges,
    headers,
  };
}
