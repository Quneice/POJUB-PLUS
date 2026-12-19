"use client";

import * as React from "react";

import { RefreshCwIcon, RotateCcwIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { AssetImportBatch, Company, EngineRecord } from "@/lib/types";

const ENGINES = [
  { value: "fofa", label: "FOFA" },
  { value: "hunter", label: "Hunter 鹰图" },
  { value: "quake", label: "Quake 360" },
  { value: "shodan", label: "Shodan" },
];

const ENGINE_FIELDS: Record<string, { name: string; label: string; secret?: boolean }[]> = {
  fofa: [
    { name: "email", label: "Email" },
    { name: "key", label: "API Key", secret: true },
  ],
  hunter: [
    { name: "username", label: "Username" },
    { name: "api_key", label: "API Key", secret: true },
  ],
  quake: [{ name: "token", label: "Token", secret: true }],
  shodan: [{ name: "api_key", label: "API Key", secret: true }],
};

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

// 预览表格每页渲染条数（仅影响 DOM 渲染；勾选状态按全局下标记录，跨页保留）。
const PREVIEW_PAGE_SIZE = 100;
// 确认导入时每次请求携带的记录数：后端按 500 条/事务落库，前端分块提交后
// 大文件导入不再受单次 HTTP 请求体 32MB 限制（批次计数用 batch_key 续传）。
const IMPORT_COMMIT_CHUNK = 2000;
// 引擎单页拉取条数（fetch_all 时作为每页大小透传给引擎；FOFA 上限 10000）。
const ENGINE_PAGE_SIZES = ["100", "500", "1000", "2000", "5000", "10000"];

export function AssetImportDrawer({
  open,
  onOpenChange,
  companies,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  companies: Company[];
  onDone: () => void;
}) {
  const [tab, setTab] = React.useState("engine");

  // engine / file preview
  const [engine, setEngine] = React.useState("fofa");
  const [query, setQuery] = React.useState("");
  const [enginePageSize, setEnginePageSize] = React.useState("1000");
  const [fetchAll, setFetchAll] = React.useState(true);
  const [searching, setSearching] = React.useState(false);
  const [records, setRecords] = React.useState<EngineRecord[]>([]);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [previewPage, setPreviewPage] = React.useState(0);
  const [total, setTotal] = React.useState(0);
  const [truncated, setTruncated] = React.useState(false);
  const [sourceMode, setSourceMode] = React.useState<"engine" | "file">("engine");
  const [fileName, setFileName] = React.useState("");
  const [detectedFormat, setDetectedFormat] = React.useState<{ engine: string; container: string } | null>(null);
  const [companyId, setCompanyId] = React.useState("");
  const [committing, setCommitting] = React.useState(false);
  const [commitProgress, setCommitProgress] = React.useState<{ done: number; total: number } | null>(null);
  const [lastResult, setLastResult] = React.useState<{
    batch_key: string;
    imported: number;
    updated: number;
    failed: number;
    errors?: string[];
  } | null>(null);

  // credentials
  const [engineSettings, setEngineSettings] = React.useState<Record<string, Record<string, unknown>>>({});
  const [credEngine, setCredEngine] = React.useState("fofa");
  const [credInputs, setCredInputs] = React.useState<Record<string, string>>({});
  const [credBusy, setCredBusy] = React.useState(false);

  // batches
  const [batches, setBatches] = React.useState<AssetImportBatch[]>([]);
  const [batchesLoading, setBatchesLoading] = React.useState(false);
  const [rollbackTarget, setRollbackTarget] = React.useState<AssetImportBatch | null>(null);
  const [rollbackBusy, setRollbackBusy] = React.useState(false);

  const loadSettings = React.useCallback(async () => {
    try {
      setEngineSettings(await api.searchEngineSettings());
    } catch {
      /* keep last snapshot */
    }
  }, []);

  const loadBatches = React.useCallback(async () => {
    setBatchesLoading(true);
    try {
      setBatches(await api.importBatches());
    } catch {
      /* ignore transient failure */
    } finally {
      setBatchesLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!open) return;
    void loadSettings();
    void loadBatches();
  }, [open, loadSettings, loadBatches]);

  React.useEffect(() => {
    const fields = ENGINE_FIELDS[credEngine] ?? [];
    const cur = engineSettings[credEngine] ?? {};
    const next: Record<string, string> = {};
    for (const f of fields) {
      next[f.name] = f.secret ? "" : String(cur[f.name] ?? "");
    }
    setCredInputs(next);
  }, [credEngine, engineSettings]);

  const configured = (eng: string) => !!engineSettings[eng]?.configured;

  const saveCreds = async () => {
    setCredBusy(true);
    try {
      const body: Record<string, unknown> = {};
      for (const f of ENGINE_FIELDS[credEngine] ?? []) {
        const val = (credInputs[f.name] ?? "").trim();
        if (f.secret) {
          if (val) body[f.name] = val;
        } else {
          body[f.name] = val;
        }
      }
      await api.saveSearchEngineSettings({ [credEngine]: body });
      toast.success(`${ENGINES.find((e) => e.value === credEngine)?.label ?? credEngine} 凭据已保存`);
      await loadSettings();
      setCredInputs((prev) => {
        const next: Record<string, string> = {};
        for (const f of ENGINE_FIELDS[credEngine] ?? []) next[f.name] = f.secret ? "" : (prev[f.name] ?? "");
        return next;
      });
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setCredBusy(false);
    }
  };

  const testCreds = async () => {
    setCredBusy(true);
    try {
      const res = await api.testSearchEngine(credEngine);
      if (res.ok) toast.success(`连接成功（命中样本 ${res.total ?? 0} 条）`);
      else toast.error(`连接失败：${res.error ?? "未知错误"}`);
    } catch (e) {
      toast.error(`测试失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setCredBusy(false);
    }
  };

  const searchEngine = async () => {
    const q = query.trim();
    if (!q) {
      toast.error('请输入查询语句或目标（如 domain="example.com"）');
      return;
    }
    setSearching(true);
    try {
      const res = await api.importEngineSearch(engine, {
        query: q,
        page: 1,
        size: Number(enginePageSize) || 1000,
        fetch_all: fetchAll,
      });
      setRecords(res.records ?? []);
      setSelected(new Set((res.records ?? []).map((_, i) => i)));
      setPreviewPage(0);
      setTotal(res.total ?? 0);
      setTruncated(!!res.truncated);
      setSourceMode("engine");
      setFileName("");
      setDetectedFormat(null);
      setLastResult(null);
    } catch (e) {
      toast.error(`查询失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setSearching(false);
    }
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    if (f.size > 100 * 1024 * 1024) {
      toast.error("文件超过 100MB 上限");
      return;
    }
    setSearching(true);
    try {
      const buf = await f.arrayBuffer();
      const res = await api.importFileParse({ content_base64: arrayBufferToBase64(buf) });
      if (res.error) {
        toast.error(`解析失败：${res.error}`);
        return;
      }
      const recs = res.records ?? [];
      setRecords(recs);
      setSelected(new Set(recs.map((_, i) => i)));
      setPreviewPage(0);
      setTotal(recs.length);
      setTruncated(!!res.truncated);
      setDetectedFormat(res.detected_format ?? null);
      setFileName(f.name);
      setSourceMode("file");
      setLastResult(null);
    } catch (err) {
      toast.error(`解析失败：${String((err as Error)?.message ?? err)}`);
    } finally {
      setSearching(false);
      e.target.value = "";
    }
  };

  const toggle = (i: number) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(i)) next.delete(i);
      else next.add(i);
      return next;
    });

  const toggleAll = () => {
    setSelected((prev) => (prev.size === records.length ? new Set() : new Set(records.map((_, i) => i))));
  };

  const commit = async () => {
    const chosen = records.filter((_, i) => selected.has(i));
    if (chosen.length === 0) {
      toast.error("请勾选要导入的记录");
      return;
    }
    setCommitting(true);
    setCommitProgress({ done: 0, total: chosen.length });
    let batchKey = "";
    let imported = 0;
    let updated = 0;
    let failed = 0;
    const allErrors: string[] = [];
    try {
      for (let start = 0; start < chosen.length; start += IMPORT_COMMIT_CHUNK) {
        const chunk = chosen.slice(start, start + IMPORT_COMMIT_CHUNK);
        const res = await api.importCommit({
          records: chunk,
          source: {
            type: sourceMode,
            engine: sourceMode === "engine" ? engine : undefined,
            query: sourceMode === "engine" ? query.trim() : undefined,
            file_name: sourceMode === "file" ? fileName : undefined,
          },
          company_id: companyId ? Number(companyId) : null,
          batch_key: batchKey || undefined,
        });
        if (!batchKey) batchKey = res.batch_key;
        imported += res.imported;
        updated += res.updated;
        failed += res.failed;
        if (res.errors && res.errors.length > 0) allErrors.push(...res.errors);
        setCommitProgress({ done: Math.min(start + chunk.length, chosen.length), total: chosen.length });
      }
      const summary = { batch_key: batchKey, imported, updated, failed, errors: allErrors.slice(0, 20) };
      setLastResult(summary);
      if (failed > 0) {
        toast.warning(`导入完成：新增 ${imported}，更新 ${updated}，失败 ${failed}`);
      } else {
        toast.success(`导入完成：新增 ${imported}，更新 ${updated}`);
      }
      setRecords([]);
      setSelected(new Set());
      setPreviewPage(0);
      void loadBatches();
      onDone();
    } catch (e) {
      // 已成功的分块已入库（批次号保留），如实提示并从结果区展示。
      if (batchKey) {
        setLastResult({ batch_key: batchKey, imported, updated, failed, errors: allErrors.slice(0, 20) });
        void loadBatches();
        onDone();
      }
      toast.error(
        `导入中断（已入库 新增 ${imported}/更新 ${updated}，批次 ${batchKey || "—"}）：${String((e as Error)?.message ?? e)}`,
      );
    } finally {
      setCommitting(false);
      setCommitProgress(null);
    }
  };

  const rollback = async () => {
    if (!rollbackTarget) return;
    setRollbackBusy(true);
    try {
      const res = await api.rollbackImportBatch(rollbackTarget.batch_key);
      toast.success(`已回滚：删除 ${res.deleted} 条，跳过 ${res.skipped} 条（已被认领/标注/再次导入的资产会保留）`);
      setRollbackTarget(null);
      void loadBatches();
      onDone();
    } catch (e) {
      toast.error(`回滚失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setRollbackBusy(false);
    }
  };

  const previewPages = Math.max(1, Math.ceil(records.length / PREVIEW_PAGE_SIZE));
  const safePreviewPage = Math.min(previewPage, previewPages - 1);
  const previewStart = safePreviewPage * PREVIEW_PAGE_SIZE;
  const visibleRecords = records.slice(previewStart, previewStart + PREVIEW_PAGE_SIZE);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[860px]! sm:max-w-[860px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>导入资产</SheetTitle>
          <SheetDescription>
            网络空间测绘平台（FOFA / Hunter / Quake / Shodan）API 查询或导出文件（xlsx / csv / json）导入。预览不落库；
            勾选确认后按批次入库，可整体回滚（仅删除该批新建且未被任务认领、未人工标注的资产）。
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden p-6">
          <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-3">
            <TabsList>
              <TabsTrigger value="engine">引擎查询</TabsTrigger>
              <TabsTrigger value="file">文件导入</TabsTrigger>
              <TabsTrigger value="batches">导入批次</TabsTrigger>
            </TabsList>

            <TabsContent value="engine" className="mt-0 space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Select value={engine} onValueChange={setEngine}>
                  <SelectTrigger className="w-36">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {ENGINES.map((e) => (
                        <SelectItem key={e.value} value={e.value}>
                          {e.label}
                          {configured(e.value) ? " ✓" : ""}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Input
                  className="min-w-64 flex-1"
                  placeholder='查询语法，如 domain="example.com" 或 ip="203.0.113.10"'
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void searchEngine();
                  }}
                />
                <Select value={enginePageSize} onValueChange={setEnginePageSize}>
                  <SelectTrigger className="w-28" title="每次向引擎请求的条数（自动翻页时每页大小）">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {ENGINE_PAGE_SIZES.map((s) => (
                        <SelectItem key={s} value={s}>
                          每页 {s} 条
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <label
                  htmlFor="ai-fetch-all"
                  className="flex items-center gap-1.5 text-xs"
                  title="自动翻页拉取引擎的全部命中结果（不再只取第一页；上限 10 万条）"
                >
                  <Checkbox id="ai-fetch-all" checked={fetchAll} onCheckedChange={(v) => setFetchAll(!!v)} />
                  拉取全部
                </label>
                <Button onClick={() => void searchEngine()} disabled={searching}>
                  {searching ? (fetchAll ? "拉取全部中…" : "查询中…") : fetchAll ? "查询并拉取全部" : "查询预览"}
                </Button>
              </div>
              {!configured(engine) && (
                <div className="rounded-md border border-warning/40 bg-warning/10 p-2 text-warning text-xs">
                  {engine} 尚未配置凭据，可在下方「引擎凭据」中填写后重试。
                </div>
              )}
              <details className="rounded-md border p-3">
                <summary className="cursor-pointer text-xs">引擎凭据（本地 settings 存储，GET 脱敏）</summary>
                <div className="mt-3 space-y-2">
                  <div className="flex flex-wrap items-end gap-2">
                    <Field className="w-40">
                      <FieldLabel htmlFor="ai-cred-engine">平台</FieldLabel>
                      <Select value={credEngine} onValueChange={setCredEngine}>
                        <SelectTrigger id="ai-cred-engine">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            {ENGINES.map((e) => (
                              <SelectItem key={e.value} value={e.value}>
                                {e.label}
                                {configured(e.value) ? " ✓" : ""}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>
                    {(ENGINE_FIELDS[credEngine] ?? []).map((f) => {
                      const cur = engineSettings[credEngine] ?? {};
                      const placeholder = f.secret
                        ? String(cur[`${f.name}_masked`] ?? "****")
                        : String(cur[f.name] ?? "");
                      return (
                        <Field key={f.name} className="min-w-48 flex-1">
                          <FieldLabel htmlFor={`ai-cred-${f.name}`}>{f.label}</FieldLabel>
                          <Input
                            id={`ai-cred-${f.name}`}
                            type={f.secret ? "password" : "text"}
                            placeholder={placeholder}
                            value={credInputs[f.name] ?? ""}
                            onChange={(e) => setCredInputs((p) => ({ ...p, [f.name]: e.target.value }))}
                          />
                        </Field>
                      );
                    })}
                    <Button variant="outline" onClick={() => void saveCreds()} disabled={credBusy}>
                      保存凭据
                    </Button>
                    <Button variant="outline" onClick={() => void testCreds()} disabled={credBusy}>
                      测试连接
                    </Button>
                  </div>
                </div>
              </details>
            </TabsContent>

            <TabsContent value="file" className="mt-0 space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-1.5 text-sm hover:bg-muted/50">
                  <UploadIcon className="size-4" />
                  <span>选择导出文件（xlsx / csv / json）</span>
                  <input
                    type="file"
                    accept=".xlsx,.csv,.json,.txt"
                    className="hidden"
                    onChange={(e) => void onFile(e)}
                    disabled={searching}
                  />
                </label>
                {searching && <span className="text-muted-foreground text-xs">解析中…</span>}
                {fileName && (
                  <span className="text-muted-foreground text-xs">
                    已解析：{fileName}
                    {detectedFormat ? `（识别为 ${detectedFormat.engine} / ${detectedFormat.container}）` : ""}
                  </span>
                )}
              </div>
              <div className="text-muted-foreground text-xs">
                自动识别 FOFA（含 GB18030 CSV）、Hunter、Quake、Shodan 导出格式并按列头映射；预览不落库。
              </div>
            </TabsContent>

            <TabsContent value="batches" className="mt-0 min-h-0 overflow-auto">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-muted-foreground text-xs">最近导入批次（可整体回滚）</span>
                <Button variant="outline" size="sm" onClick={() => void loadBatches()} disabled={batchesLoading}>
                  <RefreshCwIcon className="size-3.5" /> 刷新
                </Button>
              </div>
              <div className="rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>批次</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead className="text-right">总数</TableHead>
                      <TableHead className="text-right">新增</TableHead>
                      <TableHead className="text-right">更新</TableHead>
                      <TableHead className="text-right">失败</TableHead>
                      <TableHead>时间</TableHead>
                      <TableHead className="w-20" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {batches.map((b) => (
                      <TableRow key={b.batch_key}>
                        <TableCell className="max-w-[16rem] truncate text-xs" title={b.name}>
                          {b.name}
                        </TableCell>
                        <TableCell className="text-xs">{b.engine || b.source_type}</TableCell>
                        <TableCell className="text-right text-xs tabular-nums">{b.total_fetched}</TableCell>
                        <TableCell className="text-right text-xs tabular-nums">{b.imported}</TableCell>
                        <TableCell className="text-right text-xs tabular-nums">{b.updated}</TableCell>
                        <TableCell className="text-right text-xs tabular-nums">{b.failed}</TableCell>
                        <TableCell className="text-xs">{b.created_at}</TableCell>
                        <TableCell>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-6 px-2 text-[11px] text-destructive"
                            onClick={() => setRollbackTarget(b)}
                          >
                            <RotateCcwIcon className="size-3" /> 回滚
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                    {batches.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={8} className="py-8 text-center text-muted-foreground text-sm">
                          {batchesLoading ? "加载中…" : "暂无导入批次。"}
                        </TableCell>
                      </TableRow>
                    )}
                  </TableBody>
                </Table>
              </div>
            </TabsContent>

            {(records.length > 0 || lastResult) && (
              <div className="flex min-h-0 flex-1 flex-col gap-2">
                {records.length > 0 && (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="text-muted-foreground">
                          预览 {records.length} 条{total > records.length ? ` / 平台命中 ${total}` : ""}
                          {truncated ? "（已截断）" : ""}，已选 {selected.size} 条
                        </span>
                        {previewPages > 1 && (
                          <span className="flex items-center gap-1.5">
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-6 px-2 text-[11px]"
                              disabled={safePreviewPage <= 0}
                              onClick={() => setPreviewPage((p) => Math.max(0, p - 1))}
                            >
                              上一页
                            </Button>
                            <span className="tabular-nums">
                              {safePreviewPage + 1} / {previewPages}
                            </span>
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-6 px-2 text-[11px]"
                              disabled={safePreviewPage + 1 >= previewPages}
                              onClick={() => setPreviewPage((p) => Math.min(previewPages - 1, p + 1))}
                            >
                              下一页
                            </Button>
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <Select
                          value={companyId || "__none__"}
                          onValueChange={(v) => setCompanyId(v === "__none__" ? "" : v)}
                        >
                          <SelectTrigger size="sm" className="h-7 w-44">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              <SelectItem value="__none__">归属：按企业范围自动</SelectItem>
                              {companies.map((c) => (
                                <SelectItem key={c.id} value={String(c.id)}>
                                  显式归属：{c.name}
                                </SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        <Button size="sm" onClick={() => void commit()} disabled={committing || selected.size === 0}>
                          {committing
                            ? commitProgress
                              ? `导入中 ${commitProgress.done}/${commitProgress.total}…`
                              : "导入中…"
                            : `确认导入（${selected.size}）`}
                        </Button>
                      </div>
                    </div>
                    <div className="scrollbar-thin max-h-72 min-h-0 overflow-auto rounded-md border">
                      <Table>
                        <TableHeader className="sticky top-0 z-10 bg-card">
                          <TableRow>
                            <TableHead className="w-8">
                              <Checkbox
                                checked={selected.size === records.length && records.length > 0}
                                onCheckedChange={toggleAll}
                              />
                            </TableHead>
                            <TableHead>引擎</TableHead>
                            <TableHead>IP:端口</TableHead>
                            <TableHead>协议</TableHead>
                            <TableHead>域名</TableHead>
                            <TableHead>标题 / URL</TableHead>
                            <TableHead>Server</TableHead>
                            <TableHead>状态</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {visibleRecords.map((r, j) => {
                            const i = previewStart + j;
                            return (
                              <TableRow
                                key={`${r.engine ?? ""}|${r.ip ?? ""}|${r.port ?? ""}|${r.url ?? ""}|${i}`}
                                className={selected.has(i) ? "bg-muted/40" : undefined}
                              >
                                <TableCell>
                                  <Checkbox checked={selected.has(i)} onCheckedChange={() => toggle(i)} />
                                </TableCell>
                                <TableCell className="text-xs">{r.engine || "—"}</TableCell>
                                <TableCell className="font-mono text-xs">
                                  {r.ip || "—"}
                                  {r.port ? `:${r.port}` : ""}
                                </TableCell>
                                <TableCell className="text-xs">{r.protocol || "—"}</TableCell>
                                <TableCell className="max-w-[12rem] truncate font-mono text-xs" title={r.domain}>
                                  {r.domain || "—"}
                                </TableCell>
                                <TableCell className="max-w-[16rem] truncate text-xs" title={r.url || r.title}>
                                  {r.title || r.url || "—"}
                                </TableCell>
                                <TableCell className="max-w-[8rem] truncate text-xs">{r.server || "—"}</TableCell>
                                <TableCell>
                                  {r.preexisting ? (
                                    <Badge variant="outline" className="text-[10px]">
                                      已存在
                                    </Badge>
                                  ) : (
                                    <Badge variant="secondary" className="text-[10px]">
                                      新
                                    </Badge>
                                  )}
                                </TableCell>
                              </TableRow>
                            );
                          })}
                        </TableBody>
                      </Table>
                    </div>
                  </>
                )}
                {lastResult && (
                  <div className="rounded-md border p-3 text-xs">
                    <div>
                      最近批次 <span className="font-mono">{lastResult.batch_key}</span>：新增 {lastResult.imported}
                      ，更新 {lastResult.updated}，失败 {lastResult.failed}
                    </div>
                    {lastResult.errors && lastResult.errors.length > 0 && (
                      <ul className="mt-1 list-disc pl-4 text-destructive">
                        {lastResult.errors.slice(0, 8).map((e, i) => (
                          <li key={`${i}-${e}`} className="break-all">
                            {e}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            )}
          </Tabs>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </SheetFooter>

        <Dialog open={!!rollbackTarget} onOpenChange={(o) => !o && setRollbackTarget(null)}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>回滚导入批次</DialogTitle>
              <DialogDescription>
                将删除批次「{rollbackTarget?.name}
                」新建、且此后未被再次导入/任务认领/人工标注的资产；其余资产保留并计入跳过。
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setRollbackTarget(null)} disabled={rollbackBusy}>
                取消
              </Button>
              <Button variant="destructive" onClick={() => void rollback()} disabled={rollbackBusy}>
                {rollbackBusy ? "回滚中…" : "确认回滚"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </SheetContent>
    </Sheet>
  );
}
