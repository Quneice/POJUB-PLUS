// stores/use-stowaway-store.ts — Stowaway 多级代理图形化管理状态。
// 契约（server/stowaway_api.go）：
// - GET  /api/stowaway/status                 → StowawayStatus
// - PUT  /api/stowaway/settings               → StowawayStatus
// - POST /api/stowaway/start | /stop | /refresh → StowawayStatus
// - GET  /api/stowaway/assets                 → {items: StowawayAsset[]}
// - GET  /api/stowaway/assets/{name}          → 二进制下载
// - POST /api/stowaway/hints                  → StowawayHint
// - GET  /api/stowaway/nodes/{id}/status      → StowawayNodeStatus
// - POST /api/stowaway/nodes/{id}/{action}    → StowawayActionResult
// - POST /api/stowaway/nodes/{id}/upload      → multipart(file, remote_path)
// - GET  /api/stowaway/nodes/{id}/download?path=... → 文件下载
import { create } from "zustand";

import { api } from "@/lib/api";
import type {
  StowawayActionResult,
  StowawayAsset,
  StowawayConfigPatch,
  StowawayHint,
  StowawayHintRequest,
  StowawayNodeStatus,
  StowawayStatus,
  StowawayUploadResult,
} from "@/lib/stowaway-types";

function errorMessage(e: unknown, fallback: string): string {
  return e instanceof Error ? e.message : fallback;
}

async function postAction(run: () => Promise<StowawayActionResult>): Promise<StowawayActionResult> {
  try {
    return await run();
  } catch (e) {
    return { ok: false, output: "", error: errorMessage(e, "操作失败") };
  }
}

export interface StowawayCommandEntry {
  id: number;
  command: string;
  status: "running" | "done" | "error";
  output: string;
  error?: string;
}

interface StowawayState {
  status: StowawayStatus | null;
  assets: StowawayAsset[];
  loading: boolean;
  busy: boolean;
  error: string | null;

  /** 页面 UI 状态（路由切换后保留）：选中节点、监听端口与每节点命令行记录。 */
  selectedNodeId: number | null;
  listeningPorts: Record<number, string>;
  nodeLogs: Record<number, StowawayCommandEntry[]>;
  nodeDrafts: Record<number, string>;
  nodeHistoryPos: Record<number, number>;
  nextLogEntryId: number;

  load: () => Promise<void>;
  refreshStatus: () => Promise<void>;
  saveSettings: (patch: StowawayConfigPatch) => Promise<boolean>;
  start: () => Promise<boolean>;
  stop: () => Promise<boolean>;
  refreshTopology: () => Promise<void>;
  loadHint: (req: StowawayHintRequest) => Promise<StowawayHint | null>;
  getNodeStatus: (nodeId: number) => Promise<StowawayNodeStatus | null>;
  exec: (nodeId: number, command: string) => Promise<StowawayActionResult>;
  setMemo: (nodeId: number, memo: string) => Promise<StowawayActionResult>;
  clearMemo: (nodeId: number) => Promise<StowawayActionResult>;
  listen: (nodeId: number, mode: number, addr: string) => Promise<StowawayActionResult>;
  connect: (nodeId: number, addr: string) => Promise<StowawayActionResult>;
  startSocks: (nodeId: number, listenAddr: string, username: string, password: string) => Promise<StowawayActionResult>;
  stopSocks: (nodeId: number) => Promise<StowawayActionResult>;
  startForward: (nodeId: number, lport: number, remoteAddr: string) => Promise<StowawayActionResult>;
  stopForward: (nodeId: number) => Promise<StowawayActionResult>;
  startBackward: (nodeId: number, rport: number, lport: number) => Promise<StowawayActionResult>;
  stopBackward: (nodeId: number) => Promise<StowawayActionResult>;
  shutdownNode: (nodeId: number) => Promise<StowawayActionResult>;
  uploadToNode: (nodeId: number, file: File, remotePath: string) => Promise<StowawayUploadResult>;
  downloadFromNode: (nodeId: number, remotePath: string) => Promise<string | null>;
  downloadAsset: (name: string) => Promise<boolean>;
  setSelectedNodeId: (nodeId: number | null) => void;
  setListeningPort: (nodeId: number, port: string) => void;
  setNodeDraft: (nodeId: number, value: string) => void;
  setNodeHistoryPos: (nodeId: number, pos: number) => void;
  appendNodeLog: (nodeId: number, entry: Omit<StowawayCommandEntry, "id">) => number;
  updateNodeLog: (nodeId: number, entryId: number, patch: Partial<StowawayCommandEntry>) => void;
  clearNodeLog: (nodeId: number) => void;
  reset: () => void;
}

const initialState = {
  status: null as StowawayStatus | null,
  assets: [] as StowawayAsset[],
  loading: false,
  busy: false,
  error: null as string | null,
  selectedNodeId: null as number | null,
  listeningPorts: {} as Record<number, string>,
  nodeLogs: {} as Record<number, StowawayCommandEntry[]>,
  nodeDrafts: {} as Record<number, string>,
  nodeHistoryPos: {} as Record<number, number>,
  nextLogEntryId: 1,
};

export const useStowawayStore = create<StowawayState>()((set, get) => ({
  ...initialState,

  load: async () => {
    set({ loading: true, error: null });
    try {
      const [status, assetsResp] = await Promise.all([api.stowawayStatus(), api.stowawayAssets()]);
      set({ status, assets: assetsResp.items ?? [], loading: false });
    } catch (e) {
      set({ loading: false, error: errorMessage(e, "加载 Stowaway 状态失败") });
    }
  },

  refreshStatus: async () => {
    try {
      const status = await api.stowawayStatus();
      set({ status });
    } catch (e) {
      set({ error: errorMessage(e, "刷新 Stowaway 状态失败") });
    }
  },

  saveSettings: async (patch) => {
    set({ busy: true, error: null });
    try {
      const status = await api.stowawaySaveSettings(patch);
      set({ status, busy: false });
      return true;
    } catch (e) {
      set({ busy: false, error: errorMessage(e, "保存 Stowaway 配置失败") });
      return false;
    }
  },

  start: async () => {
    set({ busy: true, error: null });
    try {
      const status = await api.stowawayStart();
      set({ status, busy: false });
      return true;
    } catch (e) {
      set({ busy: false, error: errorMessage(e, "启动 Stowaway Admin 失败") });
      return false;
    }
  },

  stop: async () => {
    set({ busy: true, error: null });
    try {
      const status = await api.stowawayStop();
      set({ status, busy: false });
      return true;
    } catch (e) {
      set({ busy: false, error: errorMessage(e, "停止 Stowaway Admin 失败") });
      return false;
    }
  },

  refreshTopology: async () => {
    try {
      const status = await api.stowawayRefresh();
      set({ status });
    } catch (e) {
      set({ error: errorMessage(e, "刷新节点拓扑失败") });
    }
  },

  loadHint: async (req) => {
    try {
      return await api.stowawayHints(req);
    } catch (e) {
      set({ error: errorMessage(e, "生成命令提示失败") });
      return null;
    }
  },

  getNodeStatus: async (nodeId) => {
    try {
      return await api.stowawayNodeStatus(nodeId);
    } catch (e) {
      set({ error: errorMessage(e, "获取节点状态失败") });
      return null;
    }
  },

  exec: (nodeId, command) => postAction(() => api.stowawayExec(nodeId, command)),

  setMemo: (nodeId, memo) => postAction(() => api.stowawaySetMemo(nodeId, memo)),

  clearMemo: (nodeId) => postAction(() => api.stowawayClearMemo(nodeId)),

  listen: (nodeId, mode, addr) => postAction(() => api.stowawayListen(nodeId, mode, addr)),

  connect: (nodeId, addr) => postAction(() => api.stowawayConnect(nodeId, addr)),

  startSocks: (nodeId, listenAddr, username, password) =>
    postAction(() => api.stowawayStartSocks(nodeId, listenAddr, username, password)),

  stopSocks: (nodeId) => postAction(() => api.stowawayStopSocks(nodeId)),

  startForward: (nodeId, lport, remoteAddr) => postAction(() => api.stowawayStartForward(nodeId, lport, remoteAddr)),

  stopForward: (nodeId) => postAction(() => api.stowawayStopForward(nodeId)),

  startBackward: (nodeId, rport, lport) => postAction(() => api.stowawayStartBackward(nodeId, rport, lport)),

  stopBackward: (nodeId) => postAction(() => api.stowawayStopBackward(nodeId)),

  shutdownNode: (nodeId) => postAction(() => api.stowawayShutdownNode(nodeId)),

  uploadToNode: async (nodeId, file, remotePath) => {
    try {
      return await api.stowawayUploadToNode(nodeId, file, remotePath);
    } catch (e) {
      return { ok: false, output: "", error: errorMessage(e, "上传失败") };
    }
  },

  downloadFromNode: async (nodeId, remotePath) => {
    set({ error: null });
    try {
      return await api.stowawayDownloadFromNode(nodeId, remotePath);
    } catch (e) {
      set({ error: errorMessage(e, "下载失败") });
      return null;
    }
  },

  downloadAsset: async (name) => {
    set({ error: null });
    try {
      await api.stowawayDownloadAsset(name);
      return true;
    } catch (e) {
      set({ error: errorMessage(e, "下载 Agent 失败") });
      return false;
    }
  },

  setSelectedNodeId: (selectedNodeId) => set({ selectedNodeId }),

  setListeningPort: (nodeId, port) => set((state) => ({ listeningPorts: { ...state.listeningPorts, [nodeId]: port } })),

  setNodeDraft: (nodeId, value) => set((state) => ({ nodeDrafts: { ...state.nodeDrafts, [nodeId]: value } })),

  setNodeHistoryPos: (nodeId, pos) => set((state) => ({ nodeHistoryPos: { ...state.nodeHistoryPos, [nodeId]: pos } })),

  appendNodeLog: (nodeId, entry) => {
    const id = get().nextLogEntryId;
    set((state) => ({
      nextLogEntryId: id + 1,
      nodeLogs: {
        ...state.nodeLogs,
        [nodeId]: [...(state.nodeLogs[nodeId] ?? []), { ...entry, id }],
      },
    }));
    return id;
  },

  updateNodeLog: (nodeId, entryId, patch) =>
    set((state) => ({
      nodeLogs: {
        ...state.nodeLogs,
        [nodeId]: (state.nodeLogs[nodeId] ?? []).map((entry) =>
          entry.id === entryId ? { ...entry, ...patch } : entry,
        ),
      },
    })),

  clearNodeLog: (nodeId) => set((state) => ({ nodeLogs: { ...state.nodeLogs, [nodeId]: [] } })),

  reset: () => set({ ...initialState }),
}));
