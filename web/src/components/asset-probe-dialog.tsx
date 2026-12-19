"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { AssetProbeJobSnapshot } from "@/lib/types";

type ProbeScope = "selected" | "filter" | "all";

function probeStateLabel(state: string): string {
  if (state === "running") return "运行中";
  if (state === "done") return "已完成";
  return "失败";
}

export function AssetProbeDialog({
  open,
  onOpenChange,
  selectedIds,
  tab,
  dsl,
  companyId,
  includeDescendants,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedIds: number[];
  tab: string;
  dsl: string;
  companyId?: number;
  includeDescendants?: boolean;
  onDone: () => void;
}) {
  const [scope, setScope] = React.useState<ProbeScope>("filter");
  const [job, setJob] = React.useState<AssetProbeJobSnapshot | null>(null);
  const [busy, setBusy] = React.useState(false);
  const doneNotified = React.useRef(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: poll restarts only when the dialog opens; callbacks/selection are read from the open-time closure.
  React.useEffect(() => {
    if (!open) return;
    setScope(selectedIds.length > 0 ? "selected" : "filter");
    setJob(null);
    doneNotified.current = false;
    // Poll the current/last job snapshot while the dialog is open.
    let alive = true;
    const poll = async () => {
      try {
        const r = await api.assetProbe();
        if (!alive) return;
        setJob(r?.job ?? null);
        if (r?.job && r.job.state !== "running" && !doneNotified.current) {
          doneNotified.current = true;
          setBusy(false);
          onDone();
          if (r.job.state === "done") {
            toast.success(
              `探活完成：存活 ${r.job.alive} / 离线 ${r.job.offline}${r.job.skipped ? ` / 跳过 ${r.job.skipped}` : ""}`,
            );
          } else if (r.job.state === "error") {
            toast.error(`探活失败：${r.job.last_error ?? "未知错误"}`);
          }
        }
      } catch {
        /* transient poll failure — keep trying while open */
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 800);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const effectiveDsl = (() => {
    const q = dsl.trim();
    let companyClause = "";
    if (companyId) {
      companyClause = includeDescendants ? `company_subtree_id=${companyId}` : `company_id=${companyId}`;
    }
    if (q && companyClause) return `(${q}) AND ${companyClause}`;
    return q || companyClause;
  })();

  const start = async () => {
    setBusy(true);
    doneNotified.current = false;
    try {
      let req: { ids?: number[]; type?: string; dsl?: string; all?: boolean };
      if (scope === "selected") {
        req = { ids: selectedIds };
      } else if (scope === "all" || tab === "company") {
        req = { all: true };
      } else {
        req = { type: tab, dsl: effectiveDsl };
      }
      const r = await api.startAssetProbe(req);
      setJob(r.job);
      if (r.job.state !== "running") {
        doneNotified.current = true;
        setBusy(false);
      }
    } catch (e) {
      setBusy(false);
      toast.error(`启动探活失败：${String((e as Error)?.message ?? e)}`);
    }
  };

  const running = job?.state === "running";
  const pct = job && job.total > 0 ? Math.min(100, Math.round((job.done / job.total) * 100)) : 0;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>资产探活</DialogTitle>
          <DialogDescription>
            HTTP(S) / TCP / DNS 浅探活，结果写回存活状态与最近探活信息（extra.probe）。探活经当前出口代理发出；
            命中资产拦截规则的资产会被跳过，带任务上下文的探活还会校验任务已批准范围。
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <div className="grid grid-cols-[6rem_1fr] items-center gap-2 text-sm">
            <span className="text-muted-foreground">探活范围</span>
            <Select value={scope} onValueChange={(v) => setScope(v as ProbeScope)} disabled={running || busy}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="selected" disabled={selectedIds.length === 0}>
                    已选资产（{selectedIds.length}）
                  </SelectItem>
                  <SelectItem value="filter">当前页签与筛选{effectiveDsl ? `（${effectiveDsl}）` : ""}</SelectItem>
                  <SelectItem value="all">全部资产</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          {job && (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex items-center justify-between text-xs">
                <span className="text-muted-foreground">状态：{probeStateLabel(job.state)}</span>
                <span className="tabular-nums">
                  {job.done} / {job.total}
                </span>
              </div>
              <Progress value={pct} />
              <div className="grid grid-cols-4 gap-2 text-center text-xs">
                <div>
                  <div className="font-semibold text-success tabular-nums">{job.alive}</div>
                  <div className="text-muted-foreground">存活</div>
                </div>
                <div>
                  <div className="font-semibold text-muted-foreground tabular-nums">{job.offline}</div>
                  <div className="text-muted-foreground">离线</div>
                </div>
                <div>
                  <div className="font-semibold tabular-nums">{job.skipped ?? 0}</div>
                  <div className="text-muted-foreground">跳过</div>
                </div>
                <div>
                  <div className="font-semibold text-destructive tabular-nums">{job.errors}</div>
                  <div className="text-muted-foreground">错误</div>
                </div>
              </div>
              {job.last_error ? (
                <div className="break-all text-[11px] text-muted-foreground">最近提示：{job.last_error}</div>
              ) : null}
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {running ? "后台运行并关闭" : "关闭"}
          </Button>
          <Button
            onClick={() => void start()}
            disabled={busy || running || (scope === "selected" && selectedIds.length === 0)}
          >
            {busy || running ? "探活中…" : "开始探活"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
