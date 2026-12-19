"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Company, CompanyTreeNode } from "@/lib/types";
import { cn } from "@/lib/utils";

export function CompanyOrgTable({
  tree,
  loading,
  companies,
  onOpenDrawer,
  onPickAssets,
}: {
  tree: CompanyTreeNode[];
  loading: boolean;
  companies: Company[];
  onOpenDrawer: (company: Company) => void;
  onPickAssets: (company: Company) => void;
}) {
  const [collapsed, setCollapsed] = React.useState<Set<number>>(new Set());

  const countById = React.useMemo(() => {
    const m = new Map<number, number>();
    for (const c of companies) m.set(c.id, c.asset_count);
    return m;
  }, [companies]);

  const toggle = (id: number) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const rows: React.ReactNode[] = [];
  const walk = (node: CompanyTreeNode, depth: number) => {
    const kids = node.children ?? [];
    const isCollapsed = collapsed.has(node.id);
    const count = countById.get(node.id);
    rows.push(
      <TableRow
        key={node.id}
        className={cn("cursor-default", depth === 0 ? "font-medium" : "")}
        onDoubleClick={() => onPickAssets(node)}
        title="双击查看该公司资产"
      >
        <TableCell>
          <div className="flex items-center gap-1.5" style={{ paddingLeft: depth * 20 }}>
            {kids.length > 0 ? (
              <button
                type="button"
                className="text-muted-foreground"
                onClick={() => toggle(node.id)}
                aria-label="展开/折叠"
              >
                {isCollapsed ? <ChevronRightIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
              </button>
            ) : (
              <span className="inline-block size-3.5" />
            )}
            <span className="line-clamp-1">{node.name}</span>
          </div>
        </TableCell>
        <TableCell className="text-xs">{node.org_type || "—"}</TableCell>
        <TableCell className="text-xs">{node.industry || "—"}</TableCell>
        <TableCell className="text-xs">{node.website || "—"}</TableCell>
        <TableCell className="text-right text-sm tabular-nums">{count ?? "—"}</TableCell>
        <TableCell className="text-right">
          <div className="flex items-center justify-end gap-1">
            <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={() => onPickAssets(node)}>
              查看资产
            </Button>
            <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={() => onOpenDrawer(node)}>
              档案/关系
            </Button>
          </div>
        </TableCell>
      </TableRow>,
    );
    if (!isCollapsed) for (const k of kids) walk(k, depth + 1);
  };
  for (const root of tree) walk(root, 0);

  return (
    <Table>
      <TableHeader className="sticky top-0 z-10 bg-card">
        <TableRow>
          <TableHead>公司</TableHead>
          <TableHead>类型</TableHead>
          <TableHead>行业</TableHead>
          <TableHead>官网</TableHead>
          <TableHead className="w-20 text-right">资产数</TableHead>
          <TableHead className="w-48 text-right">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.length > 0 ? (
          rows
        ) : (
          <TableRow>
            <TableCell colSpan={6} className="py-12 text-center text-muted-foreground text-sm">
              {loading ? "加载中…" : "还没有企业。"}
            </TableCell>
          </TableRow>
        )}
      </TableBody>
    </Table>
  );
}
