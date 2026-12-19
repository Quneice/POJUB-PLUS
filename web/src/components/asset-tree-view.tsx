"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, PencilIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { AssetTree, AssetTreeNode } from "@/lib/types";
import { cn } from "@/lib/utils";

function statusBadge(status?: string) {
  if (!status) return null;
  if (status === "alive")
    return (
      <Badge variant="secondary" className="text-[10px] text-success">
        存活
      </Badge>
    );
  if (status === "offline")
    return (
      <Badge variant="outline" className="text-[10px] text-muted-foreground">
        离线
      </Badge>
    );
  return (
    <Badge variant="outline" className="text-[10px]">
      {status}
    </Badge>
  );
}

export function AssetTreeView({
  tree,
  loading,
  onEdit,
}: {
  tree: AssetTree | null;
  loading: boolean;
  onEdit: (assetId: number) => void;
}) {
  const [collapsed, setCollapsed] = React.useState<Set<string>>(new Set());
  const nodes = tree?.nodes ?? [];

  // biome-ignore lint/correctness/useExhaustiveDependencies: reset collapse state whenever a new tree snapshot arrives.
  React.useEffect(() => {
    setCollapsed(new Set());
  }, [tree]);

  const childrenOf = React.useMemo(() => {
    const m = new Map<string, AssetTreeNode[]>();
    for (const n of nodes) {
      const p = n.parent ?? "";
      const list = m.get(p) ?? [];
      list.push(n);
      m.set(p, list);
    }
    return m;
  }, [nodes]);

  const toggle = (key: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const filtered = !!tree && tree.matched < tree.total;
  const rows: React.ReactNode[] = [];
  const walk = (n: AssetTreeNode, depth: number) => {
    const kids = childrenOf.get(n.key) ?? [];
    const isCollapsed = collapsed.has(n.key);
    rows.push(
      <div
        key={n.key}
        className={cn(
          "flex items-center gap-2 border-b px-3 py-1.5 text-xs hover:bg-muted/40",
          filtered && !n.matched && "opacity-60",
        )}
        style={{ paddingLeft: 12 + depth * 18 }}
      >
        {kids.length > 0 ? (
          <button
            type="button"
            className="shrink-0 text-muted-foreground"
            onClick={() => toggle(n.key)}
            aria-label="展开/折叠"
          >
            {isCollapsed ? <ChevronRightIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
          </button>
        ) : (
          <span className="inline-block size-3.5 shrink-0" />
        )}
        <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
          {n.kind}
        </Badge>
        <span className="max-w-[18rem] shrink-0 truncate font-mono" title={n.label}>
          {n.label}
        </span>
        {statusBadge(n.asset_status)}
        {n.source_type ? (
          <Badge variant="outline" className="shrink-0 text-[10px] text-muted-foreground">
            {n.source_type}
          </Badge>
        ) : null}
        {n.summary ? (
          <span className="min-w-0 flex-1 truncate text-muted-foreground" title={n.summary}>
            {n.summary}
          </span>
        ) : (
          <span className="flex-1" />
        )}
        <span className="shrink-0 whitespace-nowrap text-muted-foreground tabular-nums">
          {n.services ? `服务 ${n.services} ` : ""}
          {n.endpoints ? `接口 ${n.endpoints} ` : ""}
          {n.findings ? `漏洞 ${n.findings}` : ""}
        </span>
        {n.asset_id ? (
          <Button
            variant="ghost"
            size="icon"
            className="size-6 shrink-0 text-muted-foreground"
            onClick={() => onEdit(n.asset_id as number)}
            aria-label="编辑资产"
          >
            <PencilIcon className="size-3" />
          </Button>
        ) : null}
      </div>,
    );
    if (!isCollapsed) {
      for (const k of kids) walk(k, depth + 1);
    }
  };
  for (const r of childrenOf.get("") ?? []) walk(r, 0);

  if (loading) return <div className="p-8 text-center text-muted-foreground text-sm">加载中…</div>;
  if (rows.length === 0) return <div className="p-10 text-center text-muted-foreground text-sm">暂无数据。</div>;
  return <div className="scrollbar-thin min-h-0 flex-1 overflow-auto">{rows}</div>;
}
