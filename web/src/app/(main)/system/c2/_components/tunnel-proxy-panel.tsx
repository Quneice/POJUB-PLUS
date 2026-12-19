"use client";

import * as React from "react";

import { CopyIcon, Loader2Icon, PlusIcon, RefreshCwIcon, RouteIcon, SquareIcon } from "lucide-react";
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
import { api } from "@/lib/api";
import type { TunnelRow, WebShellRow } from "@/lib/types";

type TunnelMeta = {
  proxy_type?: string;
  local_ip?: string;
  local_port?: number;
  remote_port?: number;
  custom_domain?: string;
  mode?: string;
  public_addr?: string;
};

function parseMeta(raw?: string): TunnelMeta {
  if (!raw) return {};
  try {
    return JSON.parse(raw) as TunnelMeta;
  } catch {
    return {};
  }
}

function tunnelAddr(t: TunnelRow): string {
  if (t.proxy_addr) return t.proxy_addr;
  if (t.http_addr) return t.http_addr;
  if (t.socks_addr) return t.socks_addr;
  return "";
}

function sessionState(s: WebShellRow): string {
  if (s.status) return s.status;
  if (s.last_status) return String(s.last_status);
  return "";
}

function sessionLabel(s: WebShellRow): string {
  const proto = s.shell_type ? s.shell_type : "模板型";
  const st = sessionState(s);
  return `#${s.id} ${s.name} [${proto}${st ? ` · ${st}` : ""}]`;
}

function emptyTunnelLabel(loading: boolean, tab: "forward" | "reverse"): string {
  if (loading) return "加载中…";
  return tab === "forward" ? "暂无正向代理" : "暂无反向代理";
}

// 10：C2 页「正向代理 / 反向代理 FRP」面板。
// 正向代理：基于已登记 Webshell 会话（neoreg PHP Eval 隧道或 SUO5 HTTP 隧道）在平台
// 本机 127.0.0.1 监听统一 SOCKS5+HTTP 端口，逐目标强制任务 scope 校验。
// 反向代理：经公网服务器 FRP 把目标本地服务映射到公网端口/域名（需先在设置页配置公网服务器）。
export function TunnelProxyPanel() {
  const [tab, setTab] = React.useState<"forward" | "reverse">("forward");
  const [tunnels, setTunnels] = React.useState<TunnelRow[]>([]);
  const [sessions, setSessions] = React.useState<WebShellRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [stopping, setStopping] = React.useState<number | null>(null);
  const [forwardOpen, setForwardOpen] = React.useState(false);
  const [reverseOpen, setReverseOpen] = React.useState(false);

  const [fForm, setFForm] = React.useState({
    session_id: "",
    adapter: "auto",
    mode: "auto",
    listen_port: "",
    name: "",
  });
  const [rForm, setRForm] = React.useState({
    session_id: "",
    proxy_type: "tcp",
    local_ip: "127.0.0.1",
    local_port: "",
    remote_port: "",
    custom_domain: "",
    name: "",
  });

  const load = React.useCallback(async () => {
    try {
      const [t, w] = await Promise.all([api.tunnels(), api.webshells({})]);
      setTunnels(t.items ?? []);
      setSessions(w.webshells ?? []);
    } catch (e) {
      toast.error(`加载隧道台账失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 10_000);
    return () => clearInterval(timer);
  }, [load]);

  const stopTunnel = async (t: TunnelRow) => {
    if (
      !window.confirm(
        `停止隧道 #${t.id}「${t.name || t.adapter}」？\n正向代理会关闭本机监听并清理临时脚本；反向代理会停止远端 frpc 并清理目标文件（共享 frps 保留）。`,
      )
    )
      return;
    setStopping(t.id);
    try {
      await api.stopTunnel(t.id);
      toast.success("已停止");
      void load();
    } catch (e) {
      toast.error(`停止失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setStopping(null);
    }
  };

  const submitForward = async () => {
    const sid = Number(fForm.session_id);
    if (!sid) {
      toast.error("请选择已登记的 Webshell 会话");
      return;
    }
    setBusy(true);
    try {
      const r = await api.createTunnel({
        session_id: sid,
        adapter: fForm.adapter,
        mode: fForm.adapter === "suo5" ? fForm.mode : undefined,
        listen_port: fForm.listen_port ? Number(fForm.listen_port) : undefined,
        name: fForm.name.trim() || undefined,
      });
      const addr = tunnelAddr(r.tunnel);
      toast.success(`正向代理已启动${addr ? `：${addr}` : ""}`);
      setForwardOpen(false);
      void load();
    } catch (e) {
      toast.error(`部署失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const submitReverse = async () => {
    const sid = Number(rForm.session_id);
    if (!sid) {
      toast.error("请选择已登记的 Webshell 会话");
      return;
    }
    const localPort = Number(rForm.local_port);
    if (!localPort || localPort < 1 || localPort > 65535) {
      toast.error("本地端口必须在 1-65535 之间");
      return;
    }
    const vhost = rForm.proxy_type === "http" || rForm.proxy_type === "https";
    const remotePort = vhost ? 0 : Number(rForm.remote_port);
    if (!vhost && (!remotePort || remotePort < 1 || remotePort > 65535)) {
      toast.error("tcp/udp/socks5 反向代理必须填写公网 remote_port（1-65535）");
      return;
    }
    if (vhost && !rForm.custom_domain.trim()) {
      toast.error("http/https 反向代理需要 custom_domain（或在设置页配置默认域名）");
      return;
    }
    setBusy(true);
    try {
      const r = await api.createReverseTunnel({
        session_id: sid,
        proxy_type: rForm.proxy_type,
        local_ip: rForm.local_ip.trim() || "127.0.0.1",
        local_port: localPort,
        remote_port: remotePort,
        custom_domain: vhost ? rForm.custom_domain.trim() : undefined,
        name: rForm.name.trim() || undefined,
      });
      toast.success(`反向代理已启动：${tunnelAddr(r.tunnel) || "已登记 /c2"}`);
      setReverseOpen(false);
      void load();
    } catch (e) {
      toast.error(`部署失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const forwardList = tunnels.filter((t) => t.kind !== "reverse_proxy");
  const reverseList = tunnels.filter((t) => t.kind === "reverse_proxy");
  const list = tab === "forward" ? forwardList : reverseList;
  const sessionOptions = tab === "forward" ? sessions : sessions.filter((s) => !!s.shell_type);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <RouteIcon className="size-4" /> 隧道代理（正向代理 / 反向代理 FRP）
          </CardTitle>
          <CardDescription>
            正向代理在平台本机 127.0.0.1 提供 SOCKS5+HTTP 代理经 Webshell 立足点访问内网（逐目标任务 scope 校验）；
            反向代理经公网 FRP 暴露目标本地服务（需先在「设置 → FRP 反向代理」配置公网服务器）。
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant={tab === "forward" ? "default" : "outline"} size="sm" onClick={() => setTab("forward")}>
            正向代理（{forwardList.length}）
          </Button>
          <Button variant={tab === "reverse" ? "default" : "outline"} size="sm" onClick={() => setTab("reverse")}>
            反向代理（{reverseList.length}）
          </Button>
          <Button variant="outline" size="icon" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <Button
            size="sm"
            onClick={() => {
              if (tab === "forward") {
                setFForm({
                  session_id: fForm.session_id || "",
                  adapter: "auto",
                  mode: "auto",
                  listen_port: "",
                  name: "",
                });
                setForwardOpen(true);
              } else {
                setRForm({ ...rForm, session_id: rForm.session_id || "" });
                setReverseOpen(true);
              }
            }}
          >
            <PlusIcon className="size-4" /> {tab === "forward" ? "部署正向代理" : "部署反向代理"}
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">ID</TableHead>
              <TableHead>名称 / 引擎</TableHead>
              <TableHead>{tab === "forward" ? "代理地址（仅本机回环）" : "公网地址 / 类型"}</TableHead>
              <TableHead className="hidden sm:table-cell">{tab === "forward" ? "目标" : "映射目标"}</TableHead>
              <TableHead className="w-20">任务</TableHead>
              <TableHead className="w-24">状态</TableHead>
              <TableHead className="w-24 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.length === 0 && (
              <TableRow>
                <TableCell colSpan={7} className="text-muted-foreground py-8 text-center text-sm">
                  {emptyTunnelLabel(loading, tab)}
                </TableCell>
              </TableRow>
            )}
            {list.map((t) => {
              const meta = parseMeta(t.metadata_json);
              const addr = tunnelAddr(t);
              const ptype = meta.proxy_type ?? "tcp";
              return (
                <TableRow key={t.id}>
                  <TableCell className="font-mono text-xs">#{t.id}</TableCell>
                  <TableCell className="max-w-0 text-xs">
                    <div className="truncate font-medium" title={t.name}>
                      {t.name || "—"}
                    </div>
                    <div className="text-muted-foreground truncate text-[10px]">
                      {t.adapter}
                      {meta.mode ? ` · ${meta.mode}` : ""} · 会话#{t.session_id}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-0 text-xs">
                    <div className="flex items-center gap-1">
                      <span className="truncate font-mono" title={addr}>
                        {addr || "—"}
                      </span>
                      {addr && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-6 shrink-0"
                          title="复制地址"
                          onClick={() => {
                            void navigator.clipboard?.writeText(addr);
                            toast.success("已复制");
                          }}
                        >
                          <CopyIcon className="size-3" />
                        </Button>
                      )}
                    </div>
                    {t.kind === "reverse_proxy" && (
                      <div className="text-muted-foreground truncate text-[10px]">
                        {ptype}
                        {meta.custom_domain ? ` · ${meta.custom_domain}` : ""}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="hidden max-w-0 text-xs sm:table-cell">
                    <span className="block truncate font-mono" title={t.target}>
                      {t.target || "—"}
                    </span>
                  </TableCell>
                  <TableCell className="text-xs">#{t.task_id}</TableCell>
                  <TableCell className="text-xs">
                    {t.status === "running" ? (
                      <Badge variant={t.active ? "default" : "secondary"}>{t.active ? "运行中" : "已失效"}</Badge>
                    ) : (
                      <Badge variant="outline">已停止</Badge>
                    )}
                    {t.error && (
                      <div className="text-destructive mt-1 max-w-32 truncate text-[10px]" title={t.error}>
                        {t.error}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={stopping === t.id || t.status === "stopped"}
                      onClick={() => void stopTunnel(t)}
                    >
                      {stopping === t.id ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <SquareIcon className="size-3.5" />
                      )}
                      停止
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>

      {/* 部署正向代理 */}
      <Dialog open={forwardOpen} onOpenChange={setForwardOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>部署正向代理</DialogTitle>
            <DialogDescription>
              在平台本机 127.0.0.1 监听 SOCKS5+HTTP 代理并经选定 Webshell
              立足点转发进内网；代理仅允许访问任务授权范围内的目标。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="space-y-1.5">
              <Label>Webshell 会话</Label>
              <Select value={fForm.session_id} onValueChange={(v) => setFForm({ ...fForm, session_id: v })}>
                <SelectTrigger>
                  <SelectValue placeholder="选择已登记的会话" />
                </SelectTrigger>
                <SelectContent>
                  {sessions.map((s) => (
                    <SelectItem key={s.id} value={String(s.id)}>
                      {sessionLabel(s)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>引擎</Label>
                <Select value={fForm.adapter} onValueChange={(v) => setFForm({ ...fForm, adapter: v })}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">auto（PHP→neoreg，其余→suo5）</SelectItem>
                    <SelectItem value="neoreg">neoreg（PHP Eval 无上传隧道）</SelectItem>
                    <SelectItem value="suo5">suo5（SUO5 v2.2.0 HTTP 隧道）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>SUO5 模式（仅 suo5）</Label>
                <Select
                  value={fForm.mode}
                  onValueChange={(v) => setFForm({ ...fForm, mode: v })}
                  disabled={fForm.adapter === "neoreg"}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">auto</SelectItem>
                    <SelectItem value="full">full</SelectItem>
                    <SelectItem value="half">half</SelectItem>
                    <SelectItem value="classic">classic</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>本机监听端口（可选）</Label>
                <Input
                  value={fForm.listen_port}
                  onChange={(e) => setFForm({ ...fForm, listen_port: e.target.value })}
                  placeholder="留空自动分配"
                />
              </div>
              <div className="space-y-1.5">
                <Label>名称（可选）</Label>
                <Input value={fForm.name} onChange={(e) => setFForm({ ...fForm, name: e.target.value })} />
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setForwardOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void submitForward()} disabled={busy}>
              {busy ? <Loader2Icon className="size-4 animate-spin" /> : null} 部署
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 部署反向代理 */}
      <Dialog open={reverseOpen} onOpenChange={setReverseOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>部署反向代理（FRP）</DialogTitle>
            <DialogDescription>
              平台通过 SSH 在公网服务器部署/更新 frps（token 存 vault），经 Webshell 在目标后台启动
              frpc，把目标本地服务映射到公网。 请先在「设置 → FRP 反向代理」填写公网服务器信息。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="space-y-1.5">
              <Label>Webshell 会话（协议型）</Label>
              <Select value={rForm.session_id} onValueChange={(v) => setRForm({ ...rForm, session_id: v })}>
                <SelectTrigger>
                  <SelectValue placeholder="选择协议型会话（php/phpcmd/aspx/jspjs/phpenc/jspenc）" />
                </SelectTrigger>
                <SelectContent>
                  {sessionOptions.map((s) => (
                    <SelectItem key={s.id} value={String(s.id)}>
                      {sessionLabel(s)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1.5">
                <Label>代理类型</Label>
                <Select value={rForm.proxy_type} onValueChange={(v) => setRForm({ ...rForm, proxy_type: v })}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="tcp">tcp</SelectItem>
                    <SelectItem value="udp">udp</SelectItem>
                    <SelectItem value="http">http</SelectItem>
                    <SelectItem value="https">https</SelectItem>
                    <SelectItem value="socks5">socks5</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>目标 IP</Label>
                <Input
                  value={rForm.local_ip}
                  onChange={(e) => setRForm({ ...rForm, local_ip: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label>目标端口</Label>
                <Input
                  value={rForm.local_port}
                  onChange={(e) => setRForm({ ...rForm, local_port: e.target.value })}
                  placeholder="如 80"
                />
              </div>
            </div>
            {rForm.proxy_type === "http" || rForm.proxy_type === "https" ? (
              <div className="space-y-1.5">
                <Label>自定义域名（custom_domain）</Label>
                <Input
                  value={rForm.custom_domain}
                  onChange={(e) => setRForm({ ...rForm, custom_domain: e.target.value })}
                  placeholder="app.example.com（留空取设置页默认域名）"
                />
              </div>
            ) : (
              <div className="space-y-1.5">
                <Label>公网暴露端口（remote_port）</Label>
                <Input
                  value={rForm.remote_port}
                  onChange={(e) => setRForm({ ...rForm, remote_port: e.target.value })}
                  placeholder="1-65535（需在公网服务器放行）"
                />
              </div>
            )}
            <div className="space-y-1.5">
              <Label>名称（可选）</Label>
              <Input value={rForm.name} onChange={(e) => setRForm({ ...rForm, name: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setReverseOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void submitReverse()} disabled={busy}>
              {busy ? <Loader2Icon className="size-4 animate-spin" /> : null} 部署
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
