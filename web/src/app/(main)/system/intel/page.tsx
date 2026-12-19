"use client";

import * as React from "react";

import {
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  EyeOffIcon,
  Loader2Icon,
  RefreshCwIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { IntelItem, IntelScanState } from "@/lib/types";

const PAGE_SIZE = 50;

const INTEL_TYPES: { value: string; label: string }[] = [
  { value: "api_key", label: "API Key" },
  { value: "cloud_key", label: "云凭据" },
  { value: "db_uri", label: "数据库连接串" },
  { value: "credential", label: "凭据" },
  { value: "account", label: "账号" },
  { value: "phone", label: "手机号" },
  { value: "email", label: "邮箱" },
  { value: "id_card", label: "身份证" },
  { value: "bank_card", label: "银行卡" },
  { value: "user_record", label: "用户数据" },
  { value: "person", label: "人员信息" },
  { value: "company", label: "公司名称" },
  { value: "sensitive_data", label: "敏感数据" },
  { value: "lead", label: "线索" },
  { value: "other", label: "其他" },
];

const INTEL_STATUSES: { value: string; label: string }[] = [
  { value: "new", label: "新发现" },
  { value: "suspected", label: "疑似" },
  { value: "confirmed", label: "已确认" },
  { value: "dismissed", label: "已忽略" },
  { value: "stale", label: "已过期" },
  { value: "invalid", label: "无效" },
];

function typeLabel(t: string): string {
  return INTEL_TYPES.find((o) => o.value === t)?.label ?? t ?? "其他";
}

function statusLabel(s: string): string {
  return INTEL_STATUSES.find((o) => o.value === s)?.label ?? s ?? "—";
}

function statusVariant(s: string): "default" | "secondary" | "outline" | "destructive" {
  switch (s) {
    case "confirmed":
    case "verified":
      return "default";
    case "dismissed":
    case "invalid":
      return "outline";
    case "suspected":
      return "secondary";
    default:
      return "outline";
  }
}

function typeBadgeClass(t: string): string {
  switch (t) {
    case "api_key":
    case "cloud_key":
    case "credential":
    case "db_uri":
      return "border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400";
    case "phone":
    case "email":
    case "id_card":
    case "bank_card":
    case "person":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400";
    case "user_record":
    case "sensitive_data":
      return "border-violet-500/40 bg-violet-500/10 text-violet-600 dark:text-violet-400";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

function parseAttrs(raw?: string): Record<string, unknown> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function valuePreview(v: string): string {
  const oneLine = (v ?? "").replace(/\s+/g, " ").trim();
  if (oneLine.length <= 48) return oneLine || "—";
  return `${oneLine.slice(0, 48)}…`;
}

function fmtTime(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function safeHttpURL(raw?: string): string {
  if (!raw) return "";
  return /^https?:\/\//i.test(raw) ? raw : "";
}

function csvCell(v: unknown): string {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export default function IntelPage() {
  const [items, setItems] = React.useState<IntelItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [scan, setScan] = React.useState<IntelScanState>({ enabled: true, cursor: 0 });
  const [scanBusy, setScanBusy] = React.useState(false);
  const [typeFilter, setTypeFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [queryDraft, setQueryDraft] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<IntelItem | null>(null);
  const [updatingStatus, setUpdatingStatus] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.intelItems({
        intel_type: typeFilter || undefined,
        status: statusFilter === "all" ? undefined : statusFilter,
        q: query || undefined,
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
      });
      setItems(res.items);
      setTotal(res.total);
      setCounts(res.counts);
      setError("");
    } catch (e) {
      setError(`加载情报失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [typeFilter, statusFilter, query, page]);

  const loadScanState = React.useCallback(async () => {
    try {
      setScan(await api.intelScanState());
    } catch {
      // 状态加载失败不阻塞列表
    }
  }, []);

  React.useEffect(() => {
    void loadScanState();
  }, [loadScanState]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 20_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const totalTypes = React.useMemo(() => Object.values(counts).reduce((a, b) => a + b, 0), [counts]);
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const toggleScan = async () => {
    setScanBusy(true);
    try {
      const r = await api.saveIntelScanState(!scan.enabled);
      setScan((prev) => ({ ...prev, enabled: r.enabled }));
      toast.success(r.enabled ? "自动扫描已开启" : "自动扫描已关闭");
    } catch (e) {
      toast.error(`切换失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setScanBusy(false);
    }
  };

  const rescan = async () => {
    setScanBusy(true);
    try {
      await api.rescanIntel();
      toast.success("已触发历史流量回扫，稍后自动刷新列表");
      window.setTimeout(() => void load(), 1500);
    } catch (e) {
      toast.error(`回扫失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setScanBusy(false);
    }
  };

  const copy = async (value: string) => {
    try {
      await navigator.clipboard?.writeText(value);
      toast.success("已复制");
    } catch {
      toast.error("复制失败，请手动选择文本");
    }
  };

  const exportCSV = async () => {
    const rows: IntelItem[] = [];
    try {
      for (let i = 0; i < 10; i += 1) {
        const res = await api.intelItems({
          intel_type: typeFilter || undefined,
          status: statusFilter === "all" ? undefined : statusFilter,
          q: query || undefined,
          limit: 200,
          offset: i * 200,
        });
        rows.push(...res.items);
        if (res.items.length < 200 || rows.length >= res.total) break;
      }
    } catch (e) {
      toast.error(`导出失败：${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    const header = ["类型", "标题", "值", "来源", "来源URL", "关联资产", "状态", "置信度", "采集时间"];
    const lines = [header.map(csvCell).join(",")];
    for (const it of rows) {
      lines.push(
        [
          typeLabel(it.intel_type),
          it.title,
          it.value,
          it.source ?? "",
          it.source_url ?? "",
          it.related_asset_id ? `#${it.related_asset_id}` : "",
          statusLabel(it.status),
          it.confidence ?? "",
          it.collected_at ?? "",
        ]
          .map(csvCell)
          .join(","),
      );
    }
    const blob = new Blob([`\ufeff${lines.join("\n")}`], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `intel-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(`已导出 ${rows.length} 条`);
  };

  const updateStatus = async (status: string) => {
    if (!selected) return;
    setUpdatingStatus(true);
    try {
      await api.patchIntelItem(selected.id, status);
      setSelected({ ...selected, status });
      toast.success(`已标记为「${statusLabel(status)}」`);
      void load();
    } catch (e) {
      toast.error(`更新失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setUpdatingStatus(false);
    }
  };

  const activeTypes = INTEL_TYPES.filter((o) => (counts[o.value] ?? 0) > 0 || typeFilter === o.value);
  const selectedAttrs = selected ? parseAttrs(selected.attributes) : {};
  const selectedContext = typeof selectedAttrs.context === "string" ? selectedAttrs.context : "";
  const selectedSourceURL = selected ? safeHttpURL(selected.source_url) : "";

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4">
      <header className="flex flex-wrap items-center gap-2">
        <div>
          <h1 className="text-lg font-semibold">敏感信息中心</h1>
          <p className="text-muted-foreground text-xs">
            自动收集 JS / 流量 / 工具输出中的密钥、PII、公司与用户数据；AI 也可通过 record_asset_intel
            写入；凭据类自动进入凭据中心并脱敏
          </p>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <Switch checked={scan.enabled} onCheckedChange={() => void toggleScan()} disabled={scanBusy} />
            <span className="text-xs">自动扫描：{scan.enabled ? "开" : "关"}</span>
          </div>
          <Button variant="outline" size="sm" onClick={() => void rescan()} disabled={scanBusy || !scan.enabled}>
            {scanBusy ? <Loader2Icon className="size-3.5 animate-spin" /> : <ScanSearchIcon className="size-3.5" />}
            回扫历史
          </Button>
          <Button variant="outline" size="icon" onClick={() => void load()} disabled={loading} title="刷新">
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <Button variant="outline" size="sm" onClick={() => void exportCSV()} title="导出当前筛选结果（最多 2000 条）">
            <DownloadIcon className="size-3.5" /> 导出 CSV
          </Button>
        </div>
      </header>

      <p className="flex items-start gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
        <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
        情报为敏感数据（含部分明文密钥 / PII），仅限授权范围内使用，请勿外传。凭据类情报值已脱敏，明文仅在凭据中心
        （vault 加密，按需显式揭示并写审计）。
      </p>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => {
            setTypeFilter("");
            setPage(1);
          }}
          className={`rounded-full border px-2.5 py-1 text-xs ${
            typeFilter === "" ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground"
          }`}
        >
          全部 {totalTypes}
        </button>
        {activeTypes.map((o) => (
          <button
            key={o.value}
            type="button"
            onClick={() => {
              setTypeFilter(o.value);
              setPage(1);
            }}
            className={`rounded-full border px-2.5 py-1 text-xs ${typeBadgeClass(o.value)} ${
              typeFilter === o.value ? "ring-2 ring-primary/50" : ""
            }`}
          >
            {o.label} {counts[o.value] ?? 0}
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <form
          className="flex items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setPage(1);
            setQuery(queryDraft.trim());
          }}
        >
          <Input
            value={queryDraft}
            onChange={(e) => setQueryDraft(e.target.value)}
            placeholder="搜索标题 / 值 / 来源 URL / 属性"
            className="w-64"
          />
          <Button type="submit" variant="outline" size="sm">
            搜索
          </Button>
        </form>
        <div className="w-44">
          <Select
            value={typeFilter || "all"}
            onValueChange={(v) => {
              setTypeFilter(v === "all" ? "" : v);
              setPage(1);
            }}
          >
            <SelectTrigger>
              <SelectValue placeholder="全部类型" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部类型</SelectItem>
              {INTEL_TYPES.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="w-36">
          <Select
            value={statusFilter}
            onValueChange={(v) => {
              setStatusFilter(v);
              setPage(1);
            }}
          >
            <SelectTrigger>
              <SelectValue placeholder="全部状态" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部状态</SelectItem>
              {INTEL_STATUSES.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {error && <p className="rounded-lg bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}

      <Card className="py-0">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-28">类型</TableHead>
                <TableHead>标题</TableHead>
                <TableHead>值</TableHead>
                <TableHead className="hidden md:table-cell">来源</TableHead>
                <TableHead className="w-20">关联资产</TableHead>
                <TableHead className="w-20">任务</TableHead>
                <TableHead className="w-24">状态</TableHead>
                <TableHead className="hidden lg:table-cell">采集时间</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="text-muted-foreground py-8 text-center text-sm">
                    加载中…
                  </TableCell>
                </TableRow>
              )}
              {!loading && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="text-muted-foreground py-10 text-center text-sm">
                    暂无敏感信息。开启流量扫描后，JS / 接口响应中的密钥、手机号、邮箱等会自动进入这里；AI 也可通过
                    record_asset_intel 写入。
                  </TableCell>
                </TableRow>
              )}
              {items.map((it) => (
                <TableRow key={it.id} className="cursor-pointer" onClick={() => setSelected(it)}>
                  <TableCell>
                    <Badge variant="outline" className={typeBadgeClass(it.intel_type)}>
                      {typeLabel(it.intel_type)}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-64">
                    <div className="truncate text-xs" title={it.title}>
                      {it.title || "—"}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-64">
                    <div className="truncate font-mono text-xs" title={it.value}>
                      {valuePreview(it.value)}
                    </div>
                  </TableCell>
                  <TableCell className="text-muted-foreground hidden max-w-36 truncate text-xs md:table-cell">
                    {it.source || "—"}
                  </TableCell>
                  <TableCell className="text-xs">{it.related_asset_id ? `#${it.related_asset_id}` : "—"}</TableCell>
                  <TableCell className="text-xs">{it.task_id ? `#${it.task_id}` : "—"}</TableCell>
                  <TableCell>
                    <Badge variant={statusVariant(it.status)}>{statusLabel(it.status)}</Badge>
                  </TableCell>
                  <TableCell className="text-muted-foreground hidden text-xs lg:table-cell">
                    {fmtTime(it.collected_at ?? it.created_at)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="flex items-center justify-between text-xs">
        <span className="text-muted-foreground">
          共 {total} 条 · 第 {page} / {totalPages} 页
        </span>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
            上一页
          </Button>
          <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
            下一页
          </Button>
        </div>
      </div>

      <Sheet
        open={!!selected}
        onOpenChange={(o) => {
          if (!o) setSelected(null);
        }}
      >
        <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-xl">
          {selected && (
            <>
              <SheetHeader>
                <SheetTitle className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline" className={typeBadgeClass(selected.intel_type)}>
                    {typeLabel(selected.intel_type)}
                  </Badge>
                  <Badge variant={statusVariant(selected.status)}>{statusLabel(selected.status)}</Badge>
                </SheetTitle>
                <SheetDescription>
                  置信度 {selected.confidence ?? "—"} · 敏感级 {selected.sensitivity ?? "—"} · 采集于{" "}
                  {fmtTime(selected.collected_at ?? selected.created_at)}
                </SheetDescription>
              </SheetHeader>
              <div className="grid gap-4 px-4 text-sm">
                <div>
                  <div className="text-muted-foreground mb-1 text-xs">标题</div>
                  <div className="font-medium break-all">{selected.title}</div>
                </div>
                <div>
                  <div className="text-muted-foreground mb-1 flex items-center gap-2 text-xs">
                    值
                    <Button variant="ghost" size="icon-sm" title="复制" onClick={() => void copy(selected.value)}>
                      <CopyIcon className="size-3.5" />
                    </Button>
                  </div>
                  <pre className="bg-muted max-h-72 overflow-auto rounded-md border p-2 font-mono text-xs break-all whitespace-pre-wrap">
                    {selected.value || "—"}
                  </pre>
                </div>
                {selected.intel_type === "credential" && (
                  <p className="text-muted-foreground text-xs">
                    凭据类情报的明文密钥只保存在凭据中心（vault 加密），此处仅显示脱敏值。
                  </p>
                )}
                {selectedContext && (
                  <div>
                    <div className="text-muted-foreground mb-1 text-xs">上下文</div>
                    <p className="bg-muted/50 max-h-48 overflow-auto rounded-md border p-2 text-xs break-all whitespace-pre-wrap">
                      {selectedContext}
                    </p>
                  </div>
                )}
                <dl className="grid grid-cols-[5.5rem_1fr] gap-y-1.5 text-xs">
                  <dt className="text-muted-foreground">来源</dt>
                  <dd>{selected.source || "—"}</dd>
                  <dt className="text-muted-foreground">来源 URL</dt>
                  <dd className="break-all">
                    {selectedSourceURL ? (
                      <a
                        className="text-sky-600 hover:underline dark:text-sky-400"
                        href={selectedSourceURL}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {selectedSourceURL}
                      </a>
                    ) : (
                      "—"
                    )}
                  </dd>
                  <dt className="text-muted-foreground">任务</dt>
                  <dd>{selected.task_id ? `#${selected.task_id}` : "—"}</dd>
                  <dt className="text-muted-foreground">关联资产</dt>
                  <dd>{selected.related_asset_id ? `#${selected.related_asset_id}` : "—"}</dd>
                  <dt className="text-muted-foreground">公司</dt>
                  <dd>{selected.company_id ? `#${selected.company_id}` : "—"}</dd>
                  <dt className="text-muted-foreground">规范化值</dt>
                  <dd className="break-all font-mono">{selected.normalized_value || "—"}</dd>
                </dl>
                <div className="flex flex-wrap gap-2 border-t pt-3">
                  <Button size="sm" onClick={() => void updateStatus("confirmed")} disabled={updatingStatus}>
                    <CheckIcon className="size-3.5" /> 确认
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void updateStatus("dismissed")}
                    disabled={updatingStatus}
                  >
                    <EyeOffIcon className="size-3.5" /> 忽略
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void updateStatus("suspected")}
                    disabled={updatingStatus}
                  >
                    <XIcon className="size-3.5" /> 标记疑似
                  </Button>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
