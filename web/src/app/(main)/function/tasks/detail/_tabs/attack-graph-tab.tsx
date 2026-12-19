"use client";

import * as React from "react";

import { Loader2 } from "lucide-react";

import { AttackPathGraph } from "@/components/attack-path-graph";
import { Card, CardContent } from "@/components/ui/card";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { AttackGraphEdge, AttackGraphKind, AttackGraphNode } from "@/lib/attack-graph";

const POLL_MS = 20000;

const KIND_LABEL: Record<AttackGraphKind, string> = {
  external: "外部入口",
  asset: "目标资产",
  segment: "网络分段",
  pivot: "跳板/隧道",
  finding: "漏洞",
};

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="w-16 shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function NodeDetailSheet({
  node,
  onClose,
  open,
}: {
  node: AttackGraphNode | null;
  onClose: () => void;
  open: boolean;
}) {
  return (
    <Sheet open={open} onOpenChange={(v) => !v && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{node ? `${KIND_LABEL[node.kind]} ${node.id}` : "节点详情"}</SheetTitle>
          <SheetDescription>节点来自任务已登记的 network_paths / pivots / host_access / findings。</SheetDescription>
        </SheetHeader>
        {node && (
          <div className="flex flex-col gap-3 px-4 pb-4 text-sm">
            <div>
              <DetailRow label="类型">{KIND_LABEL[node.kind]}</DetailRow>
              <DetailRow label="名称">{node.label || "—"}</DetailRow>
              {node.sublabel && <DetailRow label="摘要">{node.sublabel}</DetailRow>}
              {node.ip && <DetailRow label="IP">{node.ip}</DetailRow>}
              {node.url && <DetailRow label="URL">{node.url}</DetailRow>}
              {node.port != null && <DetailRow label="端口">{node.port}</DetailRow>}
              {node.app_name && <DetailRow label="应用">{node.app_name}</DetailRow>}
              {node.network_position && <DetailRow label="网络位置">{node.network_position}</DetailRow>}
              {node.segment_label && <DetailRow label="网段">{node.segment_label}</DetailRow>}
              {node.access_kind && (
                <DetailRow label="访问">
                  {node.access_kind}
                  {node.access_privilege ? ` / ${node.access_privilege}` : ""}
                </DetailRow>
              )}
              {node.severity && <DetailRow label="严重度">{node.severity}</DetailRow>}
              {node.confidence && <DetailRow label="置信度">{node.confidence}</DetailRow>}
              {node.status && <DetailRow label="状态">{node.status}</DetailRow>}
              {(node.finding_count ?? 0) > 0 && <DetailRow label="漏洞数">{node.finding_count}</DetailRow>}
            </div>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}

export function AttackGraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<AttackGraphNode[]>([]);
  const [edges, setEdges] = React.useState<AttackGraphEdge[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const sigRef = React.useRef("");

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = "";
    setLoading(true);
    setError("");
    const load = () => {
      api
        .attackGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([ns, es]);
          if (sig !== sigRef.current) {
            sigRef.current = sig;
            setNodes(ns);
            setEdges(es);
          }
          setLoading(false);
          setError("");
        })
        .catch((e: unknown) => {
          if (cancelled) return;
          setLoading(false);
          setError(e instanceof Error ? e.message : String(e));
        });
    };
    load();
    const timer = setInterval(load, POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  const selected = React.useMemo(() => nodes.find((n) => n.id === selectedId) ?? null, [nodes, selectedId]);

  if (loading && nodes.length === 0) {
    return (
      <div className="flex h-96 items-center justify-center text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
      </div>
    );
  }
  if (error && nodes.length === 0) {
    return (
      <Card>
        <CardContent className="flex h-64 flex-col items-center justify-center gap-1 text-sm text-muted-foreground">
          <span className="font-medium text-foreground">攻击路径加载失败</span>
          <span>{error}</span>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>{nodes.length > 0 ? `${nodes.length} 个节点 · ${edges.length} 条边 · 每 20 秒自动刷新` : ""}</span>
        <span>入口 → 跳板 → 内网分段 → 目标，漏洞节点挂在对应资产上</span>
      </div>
      <Card>
        <CardContent className="p-0">
          {nodes.length === 0 ? (
            <div className="flex h-72 flex-col items-center justify-center gap-1 text-sm text-muted-foreground">
              <span className="font-medium text-foreground">暂无攻击路径数据</span>
              <span>Agent 登记 network_paths / pivots / host_access 后，这里会生成从入口到内网的完整攻击路线。</span>
            </div>
          ) : (
            <AttackPathGraph nodes={nodes} edges={edges} onNodeSelect={(n) => setSelectedId(n.id)} height="68vh" />
          )}
        </CardContent>
      </Card>
      <NodeDetailSheet node={selected} open={selected !== null} onClose={() => setSelectedId(null)} />
    </div>
  );
}
