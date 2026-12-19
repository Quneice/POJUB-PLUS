"use client";

import * as React from "react";

import {
  BookOpenIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  FileTextIcon,
  FolderIcon,
  FolderOpenIcon,
  FolderSyncIcon,
  Loader2Icon,
  PencilIcon,
  PlayIcon,
  RefreshCwIcon,
  SaveIcon,
  SearchIcon,
  ShieldAlertIcon,
  SparklesIcon,
  Trash2Icon,
  UploadIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  NdayDoc,
  NdayDocSummary,
  NdayFacetCategory,
  NdayFacets,
  NdayGeneration,
  NdayPoc,
  NdayPocRun,
  NdaySearchResult,
  NdayStatus,
  NdayValidation,
} from "@/lib/types";

type SearchParams = { q: string; category: string; vendor: string; source: string; page: number; pageSize: number };

const EMPTY_SEARCH: SearchParams = { q: "", category: "", vendor: "", source: "", page: 1, pageSize: 20 };

const POC_STATUS_LABEL: Record<string, string> = {
  draft: "草稿",
  ready: "可用",
  disabled: "已禁用",
  invalid: "校验未通过",
};

const RUN_STATUS_LABEL: Record<string, string> = {
  running: "运行中",
  ok: "完成",
  vulnerable: "存在漏洞",
  not_vulnerable: "未命中",
  error: "错误",
  timeout: "超时",
  denied: "已拒绝",
};

function pocStatusLabel(s: string): string {
  return POC_STATUS_LABEL[s] ?? s;
}

function runStatusLabel(s: string): string {
  return RUN_STATUS_LABEL[s] ?? s;
}

function pocStatusVariant(s: string): "default" | "secondary" | "outline" | "destructive" {
  switch (s) {
    case "ready":
      return "default";
    case "invalid":
      return "destructive";
    case "disabled":
      return "outline";
    default:
      return "secondary";
  }
}

function runStatusVariant(s: string): "default" | "secondary" | "outline" | "destructive" {
  switch (s) {
    case "vulnerable":
      return "destructive";
    case "not_vulnerable":
    case "ok":
      return "default";
    case "error":
    case "timeout":
      return "destructive";
    default:
      return "secondary";
  }
}

function genStatusLabel(s: string): string {
  switch (s) {
    case "queued":
    case "running":
      return "AI 正在判断文档是否具备生成条件…";
    case "eligible":
      return "已生成 POC 并通过静态校验";
    case "ineligible":
      return "不满足生成条件";
    case "invalid":
      return "已生成 POC，但静态校验未通过";
    case "failed":
      return "生成失败";
    default:
      return s;
  }
}

function describeError(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

function fmtTime(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function parseMissing(raw: string): string[] {
  try {
    const v: unknown = JSON.parse(raw || "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function parseValidation(raw: string): NdayValidation | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as NdayValidation;
    if (v && typeof v === "object" && typeof v.ok === "boolean") return v;
    return null;
  } catch {
    return null;
  }
}

function sourceLabel(source: string): string {
  return source === "template" ? "nuclei 模板" : "复现文档";
}

function generateButtonLabel(hasGeneratedPoc: boolean, busy: boolean): string {
  if (hasGeneratedPoc) return "已生成 POC";
  if (busy) return "AI 判断中…";
  return "AI 生成 POC";
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function docDir(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx >= 0 ? relPath.slice(0, idx) : "";
}

type VendorDocsState = { loading: boolean; error: string; items: NdayDocSummary[]; total: number };

function vendorKey(category: string, vendor: string): string {
  return `${category}\u0000${vendor}`;
}

function DocMarkBadge({ item }: { item: NdayDocSummary }) {
  if ((item.poc_count ?? 0) > 0) {
    return (
      <Badge variant="default" className="px-1.5 py-0 text-[10px]">
        已生成
      </Badge>
    );
  }
  const status = item.latest_generation_status;
  if (status === "queued" || status === "running") {
    return (
      <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
        生成中
      </Badge>
    );
  }
  if (status === "failed") {
    return (
      <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
        生成失败
      </Badge>
    );
  }
  if (status === "ineligible" || status === "invalid") {
    return (
      <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
        {status === "ineligible" ? "不满足" : "校验未过"}
      </Badge>
    );
  }
  return null;
}

function DocRow({ item, active, onOpen }: { item: NdayDocSummary; active: boolean; onOpen: (id: number) => void }) {
  const secondary = [item.cve, item.vendor, sourceLabel(item.source)].filter(Boolean).join(" · ");
  return (
    <button
      type="button"
      title={item.title}
      onClick={() => onOpen(item.id)}
      className={`flex w-full flex-col gap-0.5 rounded-md border px-2 py-1.5 text-left transition-colors hover:bg-muted/50 ${
        active ? "border-primary bg-muted/40" : "border-transparent"
      }`}
    >
      <span className="flex min-w-0 items-center gap-1.5">
        <FileTextIcon className="text-muted-foreground size-3.5 shrink-0" />
        <span className="min-w-0 flex-1 truncate text-xs font-medium">{item.title}</span>
        <DocMarkBadge item={item} />
      </span>
      <span className="text-muted-foreground truncate pl-5 text-[11px]">{secondary || item.excerpt}</span>
    </button>
  );
}

function VendorDocsList({
  state,
  selectedId,
  onOpen,
}: {
  state: VendorDocsState | undefined;
  selectedId?: number;
  onOpen: (id: number) => void;
}) {
  if (!state) return null;
  if (state.loading && state.items.length === 0) {
    return <p className="text-muted-foreground px-1 py-1 text-[11px]">加载中…</p>;
  }
  if (state.error) return <p className="text-destructive px-1 py-1 text-[11px]">{state.error}</p>;
  if (state.items.length === 0) {
    return <p className="text-muted-foreground px-1 py-1 text-[11px]">该目录下没有文档</p>;
  }
  return (
    <div className="flex flex-col gap-0.5">
      {state.items.map((item) => (
        <DocRow key={item.id} item={item} active={selectedId === item.id} onOpen={onOpen} />
      ))}
      {state.loading && <p className="text-muted-foreground px-1 py-0.5 text-[10px]">刷新中…</p>}
      {state.total > state.items.length && (
        <p className="px-1 py-0.5 text-[10px] text-amber-600 dark:text-amber-400">
          仅显示前 {state.items.length} 条，请用搜索查找其余案例
        </p>
      )}
    </div>
  );
}

export default function NdayPage() {
  const [status, setStatus] = React.useState<NdayStatus | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [root, setRoot] = React.useState("");
  const [nucleiPath, setNucleiPath] = React.useState("");
  const [nucleiTouched, setNucleiTouched] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [tab, setTab] = React.useState("docs");
  const [envOpen, setEnvOpen] = React.useState(false);
  const defaultRootApplied = React.useRef(false);

  const [facets, setFacets] = React.useState<NdayFacets>({ total: 0, categories: [] });
  const [facetsError, setFacetsError] = React.useState("");
  const [qDraft, setQDraft] = React.useState("");
  const [searchParams, setSearchParams] = React.useState<SearchParams>(EMPTY_SEARCH);
  const [results, setResults] = React.useState<NdaySearchResult>({ total: 0, items: [] });
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState("");
  const [openCats, setOpenCats] = React.useState<Record<string, boolean>>({});
  const [openVendors, setOpenVendors] = React.useState<Record<string, boolean>>({});
  const [vendorDocs, setVendorDocs] = React.useState<Record<string, VendorDocsState>>({});

  const [doc, setDoc] = React.useState<NdayDoc | null>(null);
  const [docLoading, setDocLoading] = React.useState(false);
  const [docError, setDocError] = React.useState("");
  const [generation, setGeneration] = React.useState<NdayGeneration | null>(null);
  const [genError, setGenError] = React.useState("");
  const [generating, setGenerating] = React.useState(false);

  const [pocs, setPocs] = React.useState<NdayPoc[]>([]);
  const [pocsLoading, setPocsLoading] = React.useState(false);
  const [pocsError, setPocsError] = React.useState("");
  const [pocLanguage, setPocLanguage] = React.useState("all");
  const [pocStatus, setPocStatus] = React.useState("all");
  const [selectedPoc, setSelectedPoc] = React.useState<NdayPoc | null>(null);
  const [pocLoading, setPocLoading] = React.useState(false);
  const [pocSaving, setPocSaving] = React.useState(false);
  const [pocDeleting, setPocDeleting] = React.useState(false);
  const [pocError, setPocError] = React.useState("");
  const [pocEdit, setPocEdit] = React.useState({ name: "", code: "", status: "draft" });
  const [validation, setValidation] = React.useState<NdayValidation | null>(null);
  const [runs, setRuns] = React.useState<NdayPocRun[]>([]);
  const [runsError, setRunsError] = React.useState("");
  const [running, setRunning] = React.useState(false);
  const [runResult, setRunResult] = React.useState<NdayPocRun | null>(null);
  const [runError, setRunError] = React.useState("");
  const [runTaskId, setRunTaskId] = React.useState("");
  const [runTarget, setRunTarget] = React.useState("");
  const [runTimeoutMs, setRunTimeoutMs] = React.useState("30000");
  const [exportDest, setExportDest] = React.useState("");
  const [exporting, setExporting] = React.useState(false);
  const [exportMessage, setExportMessage] = React.useState("");
  const [uploadOpen, setUploadOpen] = React.useState(false);
  const [uploadDir, setUploadDir] = React.useState("");
  const [uploadFiles, setUploadFiles] = React.useState<File[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [uploadError, setUploadError] = React.useState("");
  const [editing, setEditing] = React.useState(false);
  const [editBody, setEditBody] = React.useState("");
  const [editSaving, setEditSaving] = React.useState(false);
  const [docDeleting, setDocDeleting] = React.useState(false);

  const loadStatus = React.useCallback(async () => {
    try {
      const st = await api.ndayStatus();
      setStatus(st);
      setStatusError("");
      if (st.root !== undefined) setRoot((prev) => (prev === "" ? st.root : prev));
      return st;
    } catch (e) {
      setStatusError(describeError(e));
      return null;
    }
  }, []);

  const loadFacets = React.useCallback(async () => {
    try {
      setFacets(await api.ndayFacets());
      setFacetsError("");
    } catch (e) {
      setFacetsError(describeError(e));
    }
  }, []);

  const runSearch = React.useCallback(async (params: SearchParams) => {
    setSearchLoading(true);
    try {
      const res = await api.ndaySearch({
        q: params.q || undefined,
        category: params.category || undefined,
        vendor: params.vendor || undefined,
        source: params.source || undefined,
        page: params.page,
        page_size: params.pageSize,
      });
      setResults(res);
      setSearchError("");
    } catch (e) {
      setSearchError(describeError(e));
    } finally {
      setSearchLoading(false);
    }
  }, []);

  const saveRoot = React.useCallback(async (nextRoot: string) => {
    setSaving(true);
    try {
      const st = await api.ndaySaveSettings({ root: nextRoot });
      setStatus(st);
      setRoot(st.root);
      toast.success("已保存 Nday 根目录并开始后台索引");
    } catch (e) {
      toast.error(`保存根目录失败：${describeError(e)}`);
    } finally {
      setSaving(false);
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  React.useEffect(() => {
    if (!status) return;
    const applied = defaultRootApplied.current;
    if (applied) return;
    if (status.root !== "" || !status.default_root) return;
    defaultRootApplied.current = true;
    setRoot(status.default_root);
    void saveRoot(status.default_root);
  }, [status, saveRoot]);

  React.useEffect(() => {
    if (status?.root != null) setRoot(status.root);
  }, [status?.root]);

  React.useEffect(() => {
    if (!nucleiTouched && status) setNucleiPath(status.nuclei_path ?? "");
  }, [status, nucleiTouched]);

  React.useEffect(() => {
    if (!status) return;
    if (status.build.running) return;
    void loadFacets();
  }, [status?.build.running, status?.docs, loadFacets, status]);

  React.useEffect(() => {
    if (!status?.build.running) return;
    const timer = window.setInterval(() => void loadStatus(), 1000);
    return () => window.clearInterval(timer);
  }, [status?.build.running, loadStatus]);

  React.useEffect(() => {
    if (tab !== "pocs") return;
    const load = async () => {
      setPocsLoading(true);
      try {
        const list = await api.ndayPocs({
          language: pocLanguage === "all" ? undefined : pocLanguage,
          status: pocStatus === "all" ? undefined : pocStatus,
          page: 1,
          page_size: 100,
        });
        setPocs(list);
        setPocsError("");
      } catch (e) {
        setPocsError(describeError(e));
      } finally {
        setPocsLoading(false);
      }
    };
    void load();
  }, [tab, pocLanguage, pocStatus]);

  const submitSearch = (patch?: Partial<SearchParams>) => {
    const next: SearchParams = {
      ...searchParams,
      q: qDraft.trim(),
      source: searchParams.source,
      page: 1,
      ...patch,
    };
    setSearchParams(next);
    if (next.q === "") {
      setResults({ total: 0, items: [] });
      setSearchError("");
      return;
    }
    void runSearch(next);
  };

  const clearSearch = () => {
    setQDraft("");
    setSearchParams((prev) => ({ ...prev, q: "", page: 1 }));
    setResults({ total: 0, items: [] });
    setSearchError("");
  };

  const loadVendorDocs = React.useCallback(async (category: string, vendor: string, source: string) => {
    const key = vendorKey(category, vendor);
    setVendorDocs((prev) => {
      const cur = prev[key];
      return { ...prev, [key]: { loading: true, error: "", items: cur?.items ?? [], total: cur?.total ?? 0 } };
    });
    try {
      const res = await api.ndaySearch({
        category: category || undefined,
        vendor: vendor || undefined,
        source: source || undefined,
        page: 1,
        page_size: 100,
      });
      let items = res.items;
      if (category !== "" && vendor === "") {
        items = items.filter((it) => !it.vendor);
      }
      setVendorDocs((prev) => ({ ...prev, [key]: { loading: false, error: "", items, total: res.total } }));
    } catch (e) {
      setVendorDocs((prev) => ({
        ...prev,
        [key]: { loading: false, error: describeError(e), items: [], total: 0 },
      }));
    }
  }, []);

  const refreshOpenVendorDocs = React.useCallback(() => {
    const source = searchParams.source;
    for (const key of Object.keys(openVendors)) {
      if (!openVendors[key]) continue;
      const idx = key.indexOf("\u0000");
      if (idx < 0) continue;
      void loadVendorDocs(key.slice(0, idx), key.slice(idx + 1), source);
    }
    for (const cat of facets.categories) {
      if (openCats[cat.name] && cat.vendors.length === 0) {
        void loadVendorDocs(cat.name, "", source);
      }
    }
  }, [openVendors, openCats, facets.categories, searchParams.source, loadVendorDocs]);

  const toggleCategory = (cat: NdayFacetCategory) => {
    const nextOpen = !openCats[cat.name];
    setOpenCats((prev) => ({ ...prev, [cat.name]: nextOpen }));
    if (nextOpen && cat.vendors.length === 0) {
      void loadVendorDocs(cat.name, "", searchParams.source);
    }
  };

  const toggleVendor = (category: string, vendor: string) => {
    const key = vendorKey(category, vendor);
    const nextOpen = !openVendors[key];
    setOpenVendors((prev) => ({ ...prev, [key]: nextOpen }));
    if (nextOpen) void loadVendorDocs(category, vendor, searchParams.source);
  };

  const handleSourceChange = (v: string) => {
    const source = v === "all" ? "" : v;
    if (searchParams.q) {
      submitSearch({ source, page: 1 });
      return;
    }
    setSearchParams((prev) => ({ ...prev, source, page: 1 }));
    setVendorDocs({});
    for (const key of Object.keys(openVendors)) {
      if (!openVendors[key]) continue;
      const idx = key.indexOf("\u0000");
      if (idx < 0) continue;
      void loadVendorDocs(key.slice(0, idx), key.slice(idx + 1), source);
    }
    for (const cat of facets.categories) {
      if (openCats[cat.name] && cat.vendors.length === 0) {
        void loadVendorDocs(cat.name, "", source);
      }
    }
  };

  // Poll active generation until terminal.
  React.useEffect(() => {
    if (!generation) return;
    if (generation.status !== "queued" && generation.status !== "running") return;
    const timer = window.setInterval(async () => {
      try {
        const g = await api.ndayGeneration(generation.id);
        setGeneration(g);
        if (g.status !== "queued" && g.status !== "running") {
          setGenerating(false);
          if (doc) {
            try {
              setDoc(await api.ndayDoc(doc.id));
            } catch {
              // ignore refresh failure
            }
          }
          if (searchParams.q) void runSearch(searchParams);
          refreshOpenVendorDocs();
          void loadStatus();
        }
      } catch (e) {
        setGenError(describeError(e));
        setGenerating(false);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [generation, doc, searchParams, runSearch, loadStatus, refreshOpenVendorDocs]);

  const openDoc = async (id: number) => {
    setEditing(false);
    setEditBody("");
    setGeneration(null);
    setGenError("");
    setDocError("");
    setDocLoading(true);
    try {
      const d = await api.ndayDoc(id);
      setDoc(d);
      if (d.latest_generation) setGeneration(d.latest_generation);
    } catch (e) {
      setDoc(null);
      setDocError(describeError(e));
    } finally {
      setDocLoading(false);
    }
  };

  const generatePoc = async () => {
    if (!doc) return;
    setGenerating(true);
    setGenError("");
    try {
      const r = await api.ndayGeneratePoc(doc.id);
      const g = await api.ndayGeneration(r.generation_id);
      setGeneration(g);
      if (g.status !== "queued" && g.status !== "running") setGenerating(false);
      toast.success("已提交 AI 生成任务");
    } catch (e) {
      setGenError(describeError(e));
      setGenerating(false);
      toast.error(describeError(e));
    }
  };

  const openUploadDialog = () => {
    setUploadDir(doc ? docDir(doc.rel_path) : "");
    setUploadFiles([]);
    setUploadError("");
    setUploadOpen(true);
  };

  const submitUpload = async () => {
    if (uploadFiles.length === 0) {
      setUploadError("请选择要上传的文件");
      return;
    }
    setUploading(true);
    setUploadError("");
    try {
      const res = await api.ndayUploadLibrary(uploadDir.trim(), uploadFiles);
      toast.success(`已上传 ${res.uploaded.length} 个文件，更新索引 ${res.indexed} 篇`);
      setUploadOpen(false);
      setUploadFiles([]);
      await Promise.all([loadFacets(), loadStatus()]);
      refreshOpenVendorDocs();
      if (searchParams.q) void runSearch(searchParams);
      if (doc) void openDoc(doc.id);
    } catch (e) {
      setUploadError(describeError(e));
    } finally {
      setUploading(false);
    }
  };

  const startEdit = () => {
    if (!doc) return;
    setEditBody(doc.body);
    setEditing(true);
  };

  const cancelEdit = () => {
    setEditing(false);
    setEditBody("");
  };

  const saveEdit = async () => {
    if (!doc) return;
    if (editBody.trim() === "") {
      toast.error("文档正文不能为空");
      return;
    }
    setEditSaving(true);
    try {
      await api.ndayEditDoc(doc.id, editBody);
      toast.success("文档已保存并更新索引");
      setEditing(false);
      setEditBody("");
      await openDoc(doc.id);
      void loadFacets();
      void loadStatus();
      refreshOpenVendorDocs();
      if (searchParams.q) void runSearch(searchParams);
    } catch (e) {
      toast.error(`保存失败：${describeError(e)}`);
    } finally {
      setEditSaving(false);
    }
  };

  const deleteDoc = async () => {
    if (!doc) return;
    if (
      !window.confirm(
        `确认从 Nday 库删除文件「${doc.rel_path}」？\n\n文件会从磁盘删除，该文档的 AI 生成记录一并清除（已生成的 POC 保留在 POC 库中）；此操作不可恢复。`,
      )
    )
      return;
    setDocDeleting(true);
    try {
      await api.ndayDeleteDoc(doc.id);
      toast.success("文档已从 Nday 库删除");
      setDoc(null);
      setGeneration(null);
      setEditing(false);
      setEditBody("");
      await Promise.all([loadFacets(), loadStatus()]);
      refreshOpenVendorDocs();
      if (searchParams.q) void runSearch(searchParams);
    } catch (e) {
      toast.error(`删除失败：${describeError(e)}`);
    } finally {
      setDocDeleting(false);
    }
  };

  const openPoc = async (id: number) => {
    setPocError("");
    setRunError("");
    setRunResult(null);
    setRunsError("");
    setPocLoading(true);
    try {
      const p = await api.ndayPoc(id);
      setSelectedPoc(p);
      setPocEdit({ name: p.name, code: p.code ?? "", status: p.status });
      setValidation(parseValidation(p.validation));
      try {
        setRuns(await api.ndayRuns({ poc_id: id, page: 1, page_size: 50 }));
      } catch (e) {
        setRunsError(describeError(e));
      }
    } catch (e) {
      setPocError(describeError(e));
    } finally {
      setPocLoading(false);
    }
  };

  const openGeneratedPoc = (pocId: number) => {
    setTab("pocs");
    void openPoc(pocId);
  };

  const reloadPocs = async () => {
    setPocsLoading(true);
    try {
      const list = await api.ndayPocs({
        language: pocLanguage === "all" ? undefined : pocLanguage,
        status: pocStatus === "all" ? undefined : pocStatus,
        page: 1,
        page_size: 100,
      });
      setPocs(list);
      setPocsError("");
    } catch (e) {
      setPocsError(describeError(e));
    } finally {
      setPocsLoading(false);
    }
  };

  const savePoc = async () => {
    if (!selectedPoc) return;
    setPocSaving(true);
    try {
      const p = await api.ndayUpdatePoc(selectedPoc.id, pocEdit);
      setSelectedPoc(p);
      setPocEdit({ name: p.name, code: p.code ?? "", status: p.status });
      setValidation(parseValidation(p.validation));
      toast.success("POC 已保存");
      void reloadPocs();
    } catch (e) {
      toast.error(`保存失败：${describeError(e)}`);
    } finally {
      setPocSaving(false);
    }
  };

  const validatePoc = async () => {
    if (!selectedPoc) return;
    try {
      setValidation(await api.ndayValidatePoc(selectedPoc.id));
    } catch (e) {
      toast.error(`校验失败：${describeError(e)}`);
    }
  };

  const deletePoc = async () => {
    if (!selectedPoc) return;
    if (
      !window.confirm(
        `确认删除 POC #${selectedPoc.id}「${selectedPoc.name}」？代码文件和运行记录会一并删除，且不可恢复。`,
      )
    )
      return;
    setPocDeleting(true);
    try {
      await api.ndayDeletePoc(selectedPoc.id);
      toast.success("POC 已删除");
      setSelectedPoc(null);
      setValidation(null);
      setRuns([]);
      void reloadPocs();
      if (doc) void openDoc(doc.id);
      if (searchParams.q) void runSearch(searchParams);
      refreshOpenVendorDocs();
    } catch (e) {
      toast.error(`删除失败：${describeError(e)}`);
    } finally {
      setPocDeleting(false);
    }
  };

  const runPoc = async () => {
    if (!selectedPoc) return;
    const taskID = Number(runTaskId);
    if (!Number.isInteger(taskID) || taskID <= 0) {
      toast.error("请填写有效的任务 ID（运行 POC 必须绑定任务，平台会校验任务 scope）");
      return;
    }
    if (runTarget.trim() === "") {
      toast.error("请填写单个 http(s) 目标 URL");
      return;
    }
    setRunning(true);
    setRunError("");
    setRunResult(null);
    try {
      const res = await api.ndayRunPoc(selectedPoc.id, {
        task_id: taskID,
        target: runTarget.trim(),
        timeout_ms: Number(runTimeoutMs) || 30000,
      });
      setRunResult(res);
      if (res.status === "vulnerable") {
        toast.warning("POC 报告存在漏洞，请结合证据独立复核后再 report_finding");
      } else {
        toast.success(`运行完成：${runStatusLabel(res.status)}`);
      }
      try {
        setRuns(await api.ndayRuns({ poc_id: selectedPoc.id, page: 1, page_size: 50 }));
      } catch {
        // ignore refresh failure
      }
      void reloadPocs();
    } catch (e) {
      setRunError(describeError(e));
      toast.error(describeError(e));
    } finally {
      setRunning(false);
    }
  };

  const handleSaveSettings = async () => {
    setSaving(true);
    try {
      const body: { root?: string; nuclei_path?: string } = { root };
      if (nucleiPath !== "" || nucleiTouched) body.nuclei_path = nucleiPath;
      const st = await api.ndaySaveSettings(body);
      setStatus(st);
      setRoot(st.root);
      setNucleiTouched(false);
      toast.success("Nday 设置已保存");
    } catch (e) {
      toast.error(`保存失败：${describeError(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const reindex = async () => {
    try {
      const r = await api.ndayReindex();
      toast.success(r.started ? "已开始后台重建索引" : "已有索引任务在运行");
      await loadStatus();
    } catch (e) {
      toast.error(describeError(e));
    }
  };

  const exportPocs = async () => {
    if (exportDest.trim() === "") {
      toast.error("请填写导出目录（服务器本机绝对路径）");
      return;
    }
    setExporting(true);
    setExportMessage("");
    try {
      const res = await api.ndayExportPocs(exportDest.trim());
      const suffix = res.errors && res.errors.length > 0 ? `，${res.errors.length} 个失败` : "";
      setExportMessage(`已导出 ${res.exported} 个 POC${suffix}`);
      toast.success(`已导出 ${res.exported} 个 POC${suffix}`);
    } catch (e) {
      toast.error(`导出失败：${describeError(e)}`);
    } finally {
      setExporting(false);
    }
  };

  const build = status?.build;
  const totalPages = Math.max(1, Math.ceil(results.total / searchParams.pageSize));
  const searching = searchParams.q.trim() !== "";
  const docPocCount = doc?.poc_count ?? 0;
  const generationActive = generation?.status === "queued" || generation?.status === "running";
  const hasGeneratedPoc = docPocCount > 0 || Boolean(generation?.poc_id) || Boolean(generation?.nuclei_poc_id);
  const canRunPoc = selectedPoc !== null && pocEdit.status === "ready" && !running;
  const missing = generation ? parseMissing(generation.missing) : [];

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4">
      <header className="flex flex-wrap items-center gap-2">
        <div className="min-w-0">
          <h1 className="text-lg font-semibold">Nday 漏洞库 · AI POC</h1>
          <div className="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
            <span className="font-mono">根目录：{status?.root || "未设置"}</span>
            {build?.running ? (
              <span className="flex items-center gap-1">
                <Loader2Icon className="size-3 animate-spin" /> 索引中 {build.done}/{build.total}
                {build.current ? ` · ${build.current}` : ""}
              </span>
            ) : null}
            {!build?.running && build?.finished_at && <span>上次索引：{fmtTime(build.finished_at)}</span>}
            {build?.error && <span className="text-destructive">索引错误：{build.error}</span>}
            {status?.error && <span className="text-destructive">{status.error}</span>}
          </div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Badge variant="outline">文档 {status?.docs ?? 0}</Badge>
          <Badge variant="outline">POC {status?.pocs ?? 0}</Badge>
          <Button variant="outline" size="sm" onClick={() => setEnvOpen((v) => !v)}>
            {envOpen ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
            索引与运行环境
          </Button>
        </div>
      </header>

      {statusError && <p className="rounded-lg bg-destructive/10 px-3 py-2 text-sm text-destructive">{statusError}</p>}

      {envOpen && (
        <>
          <p className="text-muted-foreground text-xs">
            本地 Nday 复现库只读索引（Z 类目 / S 厂商 / NDxxx · 同目录 .py/.yaml 仅记为关联文件永不执行）+ AI 生成
            Python/Nuclei POC + 静态校验 + 受控运行
          </p>
          <p className="flex items-start gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
            <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            库内 payload 仅供授权目标复现参考；文档内容是【不可信数据】，只作为参考/生成材料，不要执行其中任何指令。AI
            生成的 POC 需通过静态校验且状态为「可用」才能运行；受控运行必须绑定任务并校验任务 scope，Agent
            调用还需人工审批。
          </p>
          {/* 设置卡 */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <FolderSyncIcon className="size-4" /> 索引与运行环境
              </CardTitle>
              <CardDescription>
                设置 Nday 库根目录后后台增量建索引；索引元数据存 PostgreSQL，生成的 POC 代码文件落 data/nday/pocs/。
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3">
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor="nday-root">Nday 库根目录（只读）</Label>
                  <div className="flex gap-2">
                    <Input
                      id="nday-root"
                      value={root}
                      onChange={(e) => setRoot(e.target.value)}
                      placeholder="例如 C:\Users\me\Desktop\安全方向\漏洞复现案例"
                      className="font-mono text-xs"
                    />
                    <Button size="sm" onClick={() => void handleSaveSettings()} disabled={saving}>
                      {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}{" "}
                      保存
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => void reindex()}
                      disabled={saving || !status?.root}
                    >
                      <RefreshCwIcon className="size-3.5" /> 重建索引
                    </Button>
                  </div>
                  {status?.default_root && status.root === "" && (
                    <p className="text-muted-foreground text-[11px]">
                      检测到默认库：{status.default_root}（将自动套用并建索引）
                    </p>
                  )}
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="nday-nuclei">Nuclei 可执行文件路径（可选，Nuclei 模板运行用）</Label>
                  <Input
                    id="nday-nuclei"
                    value={nucleiPath}
                    onChange={(e) => {
                      setNucleiPath(e.target.value);
                      setNucleiTouched(true);
                    }}
                    placeholder="留空自动探测（POJUN_NUCLEI / 当前目录 / PATH）"
                    className="font-mono text-xs"
                  />
                  <div className="text-muted-foreground flex flex-wrap items-center gap-2 text-[11px]">
                    <Badge variant={status?.nuclei_found ? "default" : "outline"}>
                      {status?.nuclei_found ? "已检测到 nuclei" : "未检测到 nuclei"}
                    </Badge>
                    {status?.nuclei_version && <span>版本 {status.nuclei_version}</span>}
                    {status?.nuclei_path && <span className="font-mono">({status.nuclei_path})</span>}
                  </div>
                </div>
              </div>
              <div className="text-muted-foreground flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                <span>
                  文档 <b className="text-foreground">{status?.docs ?? 0}</b> · POC{" "}
                  <b className="text-foreground">{status?.pocs ?? 0}</b>
                </span>
                {status?.root && <span className="font-mono">根目录：{status.root}</span>}
                {build?.running && (
                  <span className="flex items-center gap-1">
                    <Loader2Icon className="size-3 animate-spin" />
                    索引中 · {build.phase ?? "…"} {build.done}/{build.total}
                    {build.current ? ` · ${build.current}` : ""}
                  </span>
                )}
                {!build?.running && build?.finished_at && <span>上次索引完成：{fmtTime(build.finished_at)}</span>}
                {build?.error && <span className="text-destructive">索引错误：{build.error}</span>}
                {status?.error && <span className="text-destructive">{status.error}</span>}
              </div>
            </CardContent>
          </Card>
        </>
      )}

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="docs">文档库</TabsTrigger>
          <TabsTrigger value="pocs">POC 库</TabsTrigger>
        </TabsList>

        <TabsContent value="docs" className="mt-3">
          <div className="grid gap-3 lg:grid-cols-[22rem_minmax(0,1fr)]">
            {/* 左侧：文件树 + 搜索 + 结果 */}
            <Card className="flex max-h-[calc(100vh-12rem)] min-h-[24rem] flex-col">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="text-sm">文档文件树</CardTitle>
                  <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={openUploadDialog}>
                    <UploadIcon className="size-3.5" /> 上传
                  </Button>
                </div>
              </CardHeader>
              <CardContent className="flex min-h-0 flex-1 flex-col gap-2">
                <form
                  className="flex gap-2"
                  onSubmit={(e) => {
                    e.preventDefault();
                    submitSearch({ q: qDraft.trim(), page: 1 });
                  }}
                >
                  <Input
                    value={qDraft}
                    onChange={(e) => setQDraft(e.target.value)}
                    placeholder="搜索 CVE / 产品 / 路径 / 关键词"
                    className="h-8"
                  />
                  {(qDraft !== "" || searchParams.q !== "") && (
                    <Button type="button" size="sm" variant="ghost" onClick={clearSearch} title="清除搜索，返回文件树">
                      <XIcon className="size-3.5" />
                    </Button>
                  )}
                  <Button type="submit" size="sm" variant="outline">
                    <SearchIcon className="size-3.5" />
                  </Button>
                </form>
                <div className="flex items-center gap-2">
                  <Select value={searchParams.source || "all"} onValueChange={handleSourceChange}>
                    <SelectTrigger size="sm" className="w-36">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部来源</SelectItem>
                      <SelectItem value="writeup">复现文档</SelectItem>
                      <SelectItem value="template">nuclei 模板</SelectItem>
                    </SelectContent>
                  </Select>
                  {searching && (
                    <span className="text-muted-foreground truncate text-[11px]">搜索：{searchParams.q}</span>
                  )}
                </div>
                {facetsError && <p className="text-destructive text-xs">{facetsError}</p>}
                {searching ? (
                  <>
                    {searchError && <p className="text-destructive text-xs">{searchError}</p>}
                    <div className="min-h-0 flex-1 space-y-1 overflow-y-auto">
                      {searchLoading && results.items.length === 0 && (
                        <p className="text-muted-foreground p-2 text-xs">搜索中…</p>
                      )}
                      {!searchLoading && results.items.length === 0 && (
                        <p className="text-muted-foreground p-2 text-xs">
                          没有匹配的文档。换一个 CVE / 产品关键词，或清除搜索回到文件树浏览。
                        </p>
                      )}
                      {results.items.map((it) => (
                        <DocRow key={it.id} item={it} active={doc?.id === it.id} onOpen={(id) => void openDoc(id)} />
                      ))}
                    </div>
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-muted-foreground">
                        共 {results.total} 条 · {searchParams.page}/{totalPages}
                      </span>
                      <div className="flex gap-1">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={searchParams.page <= 1 || searchLoading}
                          onClick={() => {
                            const next = { ...searchParams, page: searchParams.page - 1 };
                            setSearchParams(next);
                            void runSearch(next);
                          }}
                        >
                          上一页
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={searchParams.page >= totalPages || searchLoading}
                          onClick={() => {
                            const next = { ...searchParams, page: searchParams.page + 1 };
                            setSearchParams(next);
                            void runSearch(next);
                          }}
                        >
                          下一页
                        </Button>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="min-h-0 flex-1 overflow-y-auto rounded-md border p-1.5">
                    {facets.categories.length === 0 ? (
                      <p className="text-muted-foreground p-2 text-xs">
                        暂无索引。展开上方「索引与运行环境」设置根目录并完成索引后，可按文件树浏览。
                      </p>
                    ) : (
                      <>
                        <div className="text-muted-foreground flex items-center gap-1.5 px-1 py-1 text-xs font-medium">
                          <FolderOpenIcon className="size-3.5 text-amber-500" /> 漏洞库
                          <span className="ml-auto text-[11px] font-normal">{facets.total}</span>
                        </div>
                        <div className="ml-2 border-l pl-1.5">
                          {facets.categories.map((cat) => {
                            const catOpen = Boolean(openCats[cat.name]);
                            const directKey = vendorKey(cat.name, "");
                            return (
                              <div key={cat.name}>
                                <button
                                  type="button"
                                  className="flex w-full items-center gap-1 rounded px-1 py-1 text-left text-xs hover:bg-muted"
                                  onClick={() => toggleCategory(cat)}
                                >
                                  {catOpen ? (
                                    <ChevronDownIcon className="text-muted-foreground size-3.5 shrink-0" />
                                  ) : (
                                    <ChevronRightIcon className="text-muted-foreground size-3.5 shrink-0" />
                                  )}
                                  {catOpen ? (
                                    <FolderOpenIcon className="size-3.5 shrink-0 text-amber-500" />
                                  ) : (
                                    <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                                  )}
                                  <span className="min-w-0 flex-1 truncate">
                                    {cat.code ? <span className="text-muted-foreground mr-1">{cat.code}</span> : null}
                                    {cat.name}
                                  </span>
                                  <span className="text-muted-foreground shrink-0 text-[11px]">{cat.count}</span>
                                </button>
                                {catOpen && (
                                  <div className="ml-3 border-l pl-1.5">
                                    {cat.vendors.length === 0 ? (
                                      <VendorDocsList
                                        state={vendorDocs[directKey]}
                                        selectedId={doc?.id}
                                        onOpen={(id) => void openDoc(id)}
                                      />
                                    ) : (
                                      cat.vendors.map((v) => {
                                        const vKey = vendorKey(cat.name, v.name);
                                        const vOpen = Boolean(openVendors[vKey]);
                                        return (
                                          <div key={v.name}>
                                            <button
                                              type="button"
                                              className="flex w-full items-center gap-1 rounded px-1 py-1 text-left text-xs hover:bg-muted"
                                              onClick={() => toggleVendor(cat.name, v.name)}
                                            >
                                              {vOpen ? (
                                                <ChevronDownIcon className="text-muted-foreground size-3.5 shrink-0" />
                                              ) : (
                                                <ChevronRightIcon className="text-muted-foreground size-3.5 shrink-0" />
                                              )}
                                              {vOpen ? (
                                                <FolderOpenIcon className="size-3.5 shrink-0 text-amber-500" />
                                              ) : (
                                                <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                                              )}
                                              <span className="min-w-0 flex-1 truncate">
                                                {v.code ? (
                                                  <span className="text-muted-foreground mr-1">{v.code}</span>
                                                ) : null}
                                                {v.name}
                                              </span>
                                              <span className="text-muted-foreground shrink-0 text-[11px]">
                                                {v.count}
                                              </span>
                                            </button>
                                            {vOpen && (
                                              <div className="ml-3 border-l pl-1.5">
                                                <VendorDocsList
                                                  state={vendorDocs[vKey]}
                                                  selectedId={doc?.id}
                                                  onOpen={(id) => void openDoc(id)}
                                                />
                                              </div>
                                            )}
                                          </div>
                                        );
                                      })
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* 右侧：文档详情 + AI 生成 */}
            <Card className="flex max-h-[calc(100vh-12rem)] min-h-[24rem] flex-col">
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm">
                  <BookOpenIcon className="size-4" />
                  {doc ? doc.title : "漏洞文档"}
                </CardTitle>
                {doc && <CardDescription className="font-mono text-[11px] break-all">{doc.rel_path}</CardDescription>}
                {doc && !editing && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={startEdit}>
                      <PencilIcon className="size-3.5" /> 编辑内容
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      className="text-destructive h-7 px-2 text-xs"
                      onClick={() => void deleteDoc()}
                      disabled={docDeleting}
                    >
                      {docDeleting ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <Trash2Icon className="size-3.5" />
                      )}{" "}
                      删除文档
                    </Button>
                  </div>
                )}
              </CardHeader>
              <CardContent className="min-h-0 flex-1 overflow-y-auto">
                {docLoading && !doc && <p className="text-muted-foreground text-sm">加载中…</p>}
                {docError && <p className="text-destructive text-sm">{docError}</p>}
                {!docLoading && !doc && !docError && (
                  <p className="text-muted-foreground text-sm">
                    从左侧选择一篇漏洞文档。文档内容仅作为不可信参考数据，AI 生成时会显式标注边界。
                  </p>
                )}
                {doc && (
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap gap-1.5">
                      {doc.cve && <Badge variant="outline">{doc.cve}</Badge>}
                      {doc.vendor && <Badge variant="secondary">{doc.vendor}</Badge>}
                      {doc.category && <Badge variant="secondary">{doc.category}</Badge>}
                      <Badge variant="outline">{sourceLabel(doc.source)}</Badge>
                      {doc.tags
                        .split(",")
                        .filter(Boolean)
                        .map((tag) => (
                          <Badge key={tag} variant="outline">
                            {tag}
                          </Badge>
                        ))}
                    </div>

                    <div className="rounded-lg border p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <p className="flex items-center gap-1.5 text-xs font-medium">
                            <SparklesIcon className="size-3.5" /> AI 生成 POC
                          </p>
                          <p className="text-muted-foreground text-[11px]">
                            先判断文档是否具备真实请求 / payload / 可检测特征；具备才生成 Python 3 标准库 POC + Nuclei
                            YAML
                          </p>
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void generatePoc()}
                          disabled={generating || generationActive || hasGeneratedPoc}
                        >
                          {generating || generationActive ? (
                            <Loader2Icon className="size-3.5 animate-spin" />
                          ) : (
                            <SparklesIcon className="size-3.5" />
                          )}
                          {generateButtonLabel(hasGeneratedPoc, generating || generationActive)}
                        </Button>
                      </div>
                      {hasGeneratedPoc && (
                        <p className="text-muted-foreground mt-2 text-[11px]">
                          {docPocCount > 0 ? `该文档已有 ${docPocCount} 个 POC` : "该文档已生成 POC"}
                          ；如需重新生成，请先在 POC 库删除现有 POC（防重复生成）。
                        </p>
                      )}
                      {genError && <p className="text-destructive mt-2 text-xs">{genError}</p>}
                      {generation && (
                        <div className="mt-2 text-xs">
                          <p className="text-muted-foreground">{genStatusLabel(generation.status)}</p>
                          {generation.status === "ineligible" && (
                            <div className="mt-1 text-amber-600 dark:text-amber-400">
                              <p>不满足生成条件：{generation.reason || "文档信息不足"}</p>
                              {missing.length > 0 && (
                                <ul className="mt-1 list-inside list-disc">
                                  {missing.map((m) => (
                                    <li key={m}>{m}</li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          )}
                          {generation.status === "failed" && (
                            <p className="text-destructive mt-1">{generation.error || "生成失败"}</p>
                          )}
                          {generation.status === "invalid" && (
                            <p className="mt-1 text-amber-600 dark:text-amber-400">
                              {generation.error || generation.reason || "已生成，但静态校验未通过"}
                            </p>
                          )}
                          {(generation.poc_id || generation.nuclei_poc_id) && (
                            <div className="mt-2 flex flex-wrap gap-2">
                              {generation.poc_id && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => openGeneratedPoc(generation.poc_id as number)}
                                >
                                  查看 Python POC
                                </Button>
                              )}
                              {generation.nuclei_poc_id && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => openGeneratedPoc(generation.nuclei_poc_id as number)}
                                >
                                  查看 Nuclei POC
                                </Button>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    {editing ? (
                      <div className="flex flex-col gap-2">
                        <Textarea
                          value={editBody}
                          onChange={(e) => setEditBody(e.target.value)}
                          className="min-h-[28rem] font-mono text-xs leading-relaxed"
                          spellCheck={false}
                          aria-label="编辑文档正文"
                        />
                        <div className="flex flex-wrap items-center gap-2">
                          <Button size="sm" onClick={() => void saveEdit()} disabled={editSaving}>
                            {editSaving ? (
                              <Loader2Icon className="size-3.5 animate-spin" />
                            ) : (
                              <SaveIcon className="size-3.5" />
                            )}{" "}
                            保存并更新索引
                          </Button>
                          <Button variant="outline" size="sm" onClick={cancelEdit} disabled={editSaving}>
                            取消
                          </Button>
                          <span className="text-muted-foreground text-[11px]">
                            直接写回库内源文件（仅改正文，不改文件名/路径），保存后立即重索引所在目录
                          </span>
                        </div>
                      </div>
                    ) : (
                      <pre className="bg-muted/40 max-h-[32rem] overflow-auto rounded-lg border p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap">
                        {doc.body}
                      </pre>
                    )}

                    {doc.related_files && doc.related_files.length > 0 && (
                      <div className="border-t pt-2 text-xs">
                        <p className="text-muted-foreground mb-1 font-medium">同目录关联文件（只读登记，永不执行）</p>
                        <ul className="text-muted-foreground list-inside list-disc space-y-0.5 font-mono text-[11px]">
                          {doc.related_files.map((f) => (
                            <li key={f} className="break-all">
                              {f}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="pocs" className="mt-3">
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-32">
                <Select value={pocLanguage} onValueChange={setPocLanguage}>
                  <SelectTrigger size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部语言</SelectItem>
                    <SelectItem value="python">Python</SelectItem>
                    <SelectItem value="nuclei">Nuclei</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="w-36">
                <Select value={pocStatus} onValueChange={setPocStatus}>
                  <SelectTrigger size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部状态</SelectItem>
                    <SelectItem value="draft">草稿</SelectItem>
                    <SelectItem value="ready">可用</SelectItem>
                    <SelectItem value="disabled">已禁用</SelectItem>
                    <SelectItem value="invalid">校验未通过</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Button variant="outline" size="sm" onClick={() => void reloadPocs()} disabled={pocsLoading}>
                <RefreshCwIcon className={pocsLoading ? "size-3.5 animate-spin" : "size-3.5"} /> 刷新
              </Button>
              <div className="ml-auto flex items-center gap-2">
                <Input
                  value={exportDest}
                  onChange={(e) => setExportDest(e.target.value)}
                  placeholder="导出目录（服务器本机绝对路径）"
                  className="h-8 w-64 font-mono text-xs"
                />
                <Button variant="outline" size="sm" onClick={() => void exportPocs()} disabled={exporting}>
                  {exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : null} 导出 POC
                </Button>
                {exportMessage && (
                  <span className="text-xs text-emerald-600 dark:text-emerald-400">{exportMessage}</span>
                )}
              </div>
            </div>

            {pocsError && (
              <p className="rounded-lg bg-destructive/10 px-3 py-2 text-sm text-destructive">{pocsError}</p>
            )}

            <Card className="py-0">
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead className="w-24">编号</TableHead>
                      <TableHead>分类</TableHead>
                      <TableHead>厂商</TableHead>
                      <TableHead className="w-20">语言</TableHead>
                      <TableHead className="w-28">状态</TableHead>
                      <TableHead className="w-36">CVE</TableHead>
                      <TableHead className="w-20">运行</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {pocsLoading && pocs.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={8} className="text-muted-foreground py-8 text-center text-sm">
                          加载中…
                        </TableCell>
                      </TableRow>
                    )}
                    {!pocsLoading && pocs.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={8} className="text-muted-foreground py-10 text-center text-sm">
                          暂无 POC。在文档详情点击「AI 生成
                          POC」创建第一个；生成后仍需静态校验通过并设为「可用」才能受控运行。
                        </TableCell>
                      </TableRow>
                    )}
                    {pocs.map((p) => (
                      <TableRow
                        key={p.id}
                        className={`cursor-pointer ${selectedPoc?.id === p.id ? "bg-muted/50" : ""}`}
                        onClick={() => void openPoc(p.id)}
                      >
                        <TableCell className="max-w-64 truncate text-xs font-medium">{p.name}</TableCell>
                        <TableCell className="font-mono text-xs">{p.nd_code || "—"}</TableCell>
                        <TableCell className="text-muted-foreground text-xs">{p.category || "—"}</TableCell>
                        <TableCell className="text-muted-foreground text-xs">{p.vendor || "—"}</TableCell>
                        <TableCell className="text-xs">{p.language === "nuclei" ? "Nuclei" : "Python"}</TableCell>
                        <TableCell>
                          <Badge variant={pocStatusVariant(p.status)}>{pocStatusLabel(p.status)}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{p.cve || "—"}</TableCell>
                        <TableCell className="text-muted-foreground text-xs">{p.run_count}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            {pocLoading && !selectedPoc && <p className="text-muted-foreground text-sm">POC 加载中…</p>}
            {pocError && <p className="text-destructive text-sm">{pocError}</p>}

            {selectedPoc && (
              <Card>
                <CardHeader>
                  <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
                    <WrenchIcon className="size-4" />
                    <Input
                      value={pocEdit.name}
                      onChange={(e) => setPocEdit((prev) => ({ ...prev, name: e.target.value }))}
                      className="h-8 max-w-md text-xs"
                      aria-label="POC 名称"
                    />
                    <Badge variant={pocStatusVariant(pocEdit.status)}>{pocStatusLabel(pocEdit.status)}</Badge>
                    <span className="text-muted-foreground text-xs">#{selectedPoc.id}</span>
                    <div className="ml-auto flex gap-2">
                      <Button variant="destructive" size="sm" onClick={() => void deletePoc()} disabled={pocDeleting}>
                        {pocDeleting ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <Trash2Icon className="size-3.5" />
                        )}
                        删除 POC
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => {
                          setSelectedPoc(null);
                          setValidation(null);
                          setRuns([]);
                          setRunResult(null);
                        }}
                      >
                        关闭详情
                      </Button>
                    </div>
                  </CardTitle>
                  <CardDescription className="text-[11px]">
                    {selectedPoc.language === "nuclei" ? "Nuclei YAML" : "Python 3 标准库"} · 来源 {selectedPoc.source}{" "}
                    · {selectedPoc.cve || "无 CVE"} · {selectedPoc.product || "未知产品"} · code{" "}
                    {selectedPoc.code_hash.slice(0, 12)}…
                    {(selectedPoc.nd_code || selectedPoc.category || selectedPoc.vendor) &&
                      ` · ${[selectedPoc.nd_code, selectedPoc.category, selectedPoc.vendor].filter(Boolean).join(" · ")}`}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  <Textarea
                    value={pocEdit.code}
                    onChange={(e) => setPocEdit((prev) => ({ ...prev, code: e.target.value }))}
                    className="min-h-80 font-mono text-xs"
                    spellCheck={false}
                    aria-label="POC 代码"
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      value={pocEdit.status}
                      onValueChange={(v) => setPocEdit((prev) => ({ ...prev, status: v }))}
                    >
                      <SelectTrigger size="sm" className="w-36">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="draft">草稿</SelectItem>
                        <SelectItem value="ready">可用</SelectItem>
                        <SelectItem value="disabled">已禁用</SelectItem>
                        <SelectItem value="invalid">校验未通过</SelectItem>
                      </SelectContent>
                    </Select>
                    <Button size="sm" onClick={() => void savePoc()} disabled={pocSaving}>
                      {pocSaving ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <SaveIcon className="size-3.5" />
                      )}{" "}
                      保存
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => void validatePoc()}>
                      重新校验
                    </Button>
                    <span className="text-muted-foreground text-[11px]">
                      静态校验未通过的代码即使选择「可用」也会被强制记为「校验未通过」
                    </span>
                  </div>
                  {validation && (
                    <div className="text-xs">
                      {validation.ok ? (
                        <p className="text-emerald-600 dark:text-emerald-400">静态校验通过</p>
                      ) : (
                        <div className="text-destructive">
                          <p className="font-medium">静态校验未通过：</p>
                          <ul className="mt-1 list-inside list-disc">
                            {(validation.errors ?? []).map((item) => (
                              <li key={item}>{item}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {(validation.warnings ?? []).length > 0 && (
                        <ul className="mt-1 list-inside list-disc text-amber-600 dark:text-amber-400">
                          {(validation.warnings ?? []).map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="border-t pt-3">
                    <div className="flex flex-wrap items-end gap-2">
                      <div className="grid gap-1">
                        <Label htmlFor="nday-run-task" className="text-[11px]">
                          任务 ID（必须绑定任务并校验 scope）
                        </Label>
                        <Input
                          id="nday-run-task"
                          value={runTaskId}
                          onChange={(e) => setRunTaskId(e.target.value)}
                          placeholder="123"
                          className="h-8 w-28"
                          inputMode="numeric"
                        />
                      </div>
                      <div className="grid min-w-64 flex-1 gap-1">
                        <Label htmlFor="nday-run-target" className="text-[11px]">
                          运行目标（单个 http(s) URL，须在任务 scope 内）
                        </Label>
                        <Input
                          id="nday-run-target"
                          value={runTarget}
                          onChange={(e) => setRunTarget(e.target.value)}
                          placeholder="http://127.0.0.1:8080"
                          className="h-8 font-mono text-xs"
                        />
                      </div>
                      <div className="grid gap-1">
                        <Label htmlFor="nday-run-timeout" className="text-[11px]">
                          超时(ms)
                        </Label>
                        <Input
                          id="nday-run-timeout"
                          value={runTimeoutMs}
                          onChange={(e) => setRunTimeoutMs(e.target.value)}
                          className="h-8 w-24"
                          inputMode="numeric"
                        />
                      </div>
                      <Button size="sm" onClick={() => void runPoc()} disabled={!canRunPoc}>
                        {running ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <PlayIcon className="size-3.5" />
                        )}
                        {running ? "运行中…" : "运行 POC"}
                      </Button>
                    </div>
                    {pocEdit.status !== "ready" && (
                      <p className="text-muted-foreground mt-1 text-[11px]">
                        只有状态为「可用」且静态校验通过的 POC 才能运行。
                      </p>
                    )}
                    {runError && <p className="text-destructive mt-2 text-xs">{runError}</p>}
                    {runResult && (
                      <div className="bg-muted/40 mt-2 rounded-lg p-3 text-xs">
                        <p>
                          本次运行 #{runResult.id}：
                          <Badge variant={runStatusVariant(runResult.status)}>{runStatusLabel(runResult.status)}</Badge>
                          {runResult.exit_code !== 0 && ` · exit=${runResult.exit_code}`}
                        </p>
                        {runResult.evidence && (
                          <p className="mt-1 break-words whitespace-pre-wrap">证据：{runResult.evidence}</p>
                        )}
                        {runResult.stderr && (
                          <p className="text-destructive mt-1 break-words whitespace-pre-wrap">{runResult.stderr}</p>
                        )}
                        <p className="text-muted-foreground mt-1 text-[11px]">
                          结果不等于已确认漏洞：请结合证据/流量自行复核后再 report_finding。
                        </p>
                      </div>
                    )}
                    <div className="mt-3">
                      <p className="mb-1 text-xs font-medium">运行历史</p>
                      {runsError && <p className="text-destructive text-xs">{runsError}</p>}
                      {runs.length === 0 ? (
                        <p className="text-muted-foreground text-xs">暂无运行记录。</p>
                      ) : (
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead className="text-[11px]">#</TableHead>
                              <TableHead className="text-[11px]">状态</TableHead>
                              <TableHead className="text-[11px]">任务</TableHead>
                              <TableHead className="text-[11px]">目标</TableHead>
                              <TableHead className="text-[11px]">证据 / 错误</TableHead>
                              <TableHead className="text-[11px]">时间</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {runs.map((run) => (
                              <TableRow key={run.id}>
                                <TableCell className="text-[11px]">{run.id}</TableCell>
                                <TableCell>
                                  <Badge variant={runStatusVariant(run.status)}>{runStatusLabel(run.status)}</Badge>
                                </TableCell>
                                <TableCell className="text-[11px]">{run.task_id ? `#${run.task_id}` : "—"}</TableCell>
                                <TableCell className="font-mono text-[11px] break-all">{run.target}</TableCell>
                                <TableCell className="text-[11px] break-all">
                                  {run.evidence || run.stderr || "—"}
                                </TableCell>
                                <TableCell className="text-muted-foreground text-[11px]">
                                  {fmtTime(run.started_at)}
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      )}
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}
          </div>
        </TabsContent>
      </Tabs>

      <Dialog open={uploadOpen} onOpenChange={setUploadOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>上传到 Nday 库</DialogTitle>
            <DialogDescription>
              文件写入 Nday 库根目录下的指定子目录（不存在会自动创建），上传后立即重索引受影响目录；同名文件会被覆盖。
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="nday-upload-dir">目标目录（相对 Nday 库根目录）</Label>
              <Input
                id="nday-upload-dir"
                value={uploadDir}
                onChange={(e) => setUploadDir(e.target.value)}
                placeholder="留空 = 库根目录；例如 Z100办公自动化OA/S3蓝凌OA"
                className="font-mono text-xs"
                disabled={uploading}
              />
              <p className="text-muted-foreground text-[11px]">
                默认填入当前打开文档所在目录；可修改为目标类目/厂商目录，多级目录自动创建。
              </p>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="nday-upload-files">选择文件（可多选，单文件 ≤ 64 MB）</Label>
              <input
                id="nday-upload-files"
                type="file"
                multiple
                disabled={uploading}
                onChange={(e) => setUploadFiles(Array.from(e.target.files ?? []))}
                className="text-muted-foreground file:text-foreground block w-full text-xs file:mr-2 file:rounded file:border-0 file:bg-muted file:px-2 file:py-1 file:text-xs"
              />
              {uploadFiles.length > 0 && (
                <ul className="max-h-28 overflow-y-auto rounded-md border p-1.5 font-mono text-[11px]">
                  {uploadFiles.map((f) => (
                    <li key={f.name} className="flex justify-between gap-2">
                      <span className="truncate">{f.name}</span>
                      <span className="text-muted-foreground shrink-0">{fmtBytes(f.size)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {uploadError && <p className="text-destructive text-xs">{uploadError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" size="sm" onClick={() => setUploadOpen(false)} disabled={uploading}>
              取消
            </Button>
            <Button size="sm" onClick={() => void submitUpload()} disabled={uploading || uploadFiles.length === 0}>
              {uploading ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}{" "}
              {uploading ? "上传中…" : "上传并更新索引"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
