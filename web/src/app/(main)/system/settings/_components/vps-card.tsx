"use client";

import * as React from "react";

import { KeyRoundIcon, RefreshCwIcon, ServerIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { VpsSettings, VpsSettingsPatch } from "@/lib/types";

type VpsForm = {
  host: string;
  ssh_port: string;
  ssh_user: string;
  ssh_password: string;
  ssh_key: string;
  domain: string;
  label: string;
};

const EMPTY_FORM: VpsForm = {
  host: "",
  ssh_port: "22",
  ssh_user: "root",
  ssh_password: "",
  ssh_key: "",
  domain: "",
  label: "",
};

function formFromSettings(s: VpsSettings): VpsForm {
  return {
    host: s.host,
    ssh_port: String(s.ssh_port || 22),
    ssh_user: s.ssh_user,
    ssh_password: "",
    ssh_key: "",
    domain: s.domain,
    label: s.label,
  };
}

function intOrUndefined(v: string): number | undefined {
  const n = Number(v.trim());
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : undefined;
}

function vpsStatusLabel(s: VpsSettings | null): string {
  if (s?.configured) return "已配置";
  if (s?.host) return "缺少 SSH 凭据";
  return "未配置";
}

/**
 * 统一 VPS / 公网服务器配置卡：FRP 反向代理、C2 反弹回连（LHOST + SSH 反向隧道）、
 * JNDI / 监听器 / FRP 渗透工具共用这一处配置。SSH 密码与私钥只存凭据保险库
 * （vault），接口只返回已配置标记，页面不回显明文；留空表示保持原值不变。
 */
export function VpsCard() {
  const [settings, setSettings] = React.useState<VpsSettings | null>(null);
  const [form, setForm] = React.useState<VpsForm>(EMPTY_FORM);
  const [busy, setBusy] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const s = await api.vpsSettings();
      setSettings(s);
      setForm(formFromSettings(s));
    } catch (e) {
      toast.error(`加载 VPS 配置失败：${String((e as Error)?.message ?? e)}`);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const set = (k: keyof VpsForm) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    setForm((prev) => ({ ...prev, [k]: e.target.value }));

  const applySaved = (s: VpsSettings) => {
    setSettings(s);
    setForm(formFromSettings(s));
  };

  const save = async () => {
    setBusy(true);
    try {
      const body: VpsSettingsPatch = {
        host: form.host.trim(),
        ssh_port: intOrUndefined(form.ssh_port),
        ssh_user: form.ssh_user.trim(),
        domain: form.domain.trim(),
        label: form.label.trim(),
      };
      if (form.ssh_password !== "") body.ssh_password = form.ssh_password;
      if (form.ssh_key.trim() !== "") body.ssh_key = form.ssh_key.trim();
      const r = await api.saveVpsSettings(body);
      applySaved(r.settings);
      toast.success("VPS 服务器配置已保存");
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const clearSecret = async (kind: "password" | "key") => {
    const label = kind === "password" ? "SSH 密码" : "SSH 私钥";
    if (!window.confirm(`清除 VPS 的 ${label}？依赖它的 FRP / C2 中继 / 渗透工具将无法再通过 SSH 连接该 VPS。`)) {
      return;
    }
    setClearing(true);
    try {
      const r = await api.saveVpsSettings(kind === "password" ? { clear_password: true } : { clear_key: true });
      applySaved(r.settings);
      toast.success(`已清除 ${label}`);
    } catch (e) {
      toast.error(`清除失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setClearing(false);
    }
  };

  const s = settings;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ServerIcon className="size-4" />
          VPS 服务器（统一公网服务器）
        </CardTitle>
        <CardDescription>
          只配这一处，所有需要远程服务器的能力自动复用：<b>FRP 反向代理</b>（frps SSH 部署 / server_addr /
          自定义域名）、<b>C2 反弹回连</b>（监听器 LHOST + SSH 反向隧道）、
          <b>JNDI / 远程监听器 / FRP 工具</b>（参数留空时自动回填 ssh_host、ssh_user、ssh_pass/ssh_key、lhost、
          server_addr）。SSH 密码与私钥只存凭据保险库（vault），页面不回显明文；旧 FRP
          公网服务器配置会作为兜底兼容读取。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Badge variant={s?.configured ? "default" : "outline"}>VPS：{vpsStatusLabel(s)}</Badge>
          <Badge variant={s?.ssh_password_set ? "default" : "outline"}>
            SSH 密码：{s?.ssh_password_set ? "已配置" : "未配置"}
          </Badge>
          <Badge variant={s?.ssh_key_set ? "default" : "outline"}>
            SSH 私钥：{s?.ssh_key_set ? "已配置" : "未配置（密码与私钥至少一项）"}
          </Badge>
        </div>

        {s?.inherited_from_frp && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs">
            当前显示的是旧「FRP 反向代理」中配置的公网服务器信息。保存后会写入新的统一 VPS 配置并优先生效。
          </div>
        )}

        <div className="grid gap-3 md:grid-cols-3">
          <div className="grid gap-1.5 md:col-span-2">
            <Label htmlFor="vps-host">VPS 公网地址（IP / 域名）</Label>
            <Input
              id="vps-host"
              value={form.host}
              onChange={set("host")}
              placeholder="例如 1.2.3.4 或 vps.example.com"
              className="font-mono"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="vps-ssh-port">SSH 端口</Label>
            <Input id="vps-ssh-port" value={form.ssh_port} onChange={set("ssh_port")} inputMode="numeric" />
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="vps-ssh-user">SSH 用户</Label>
            <Input id="vps-ssh-user" value={form.ssh_user} onChange={set("ssh_user")} placeholder="root" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="vps-domain">默认自定义域名（可选，FRP http/https）</Label>
            <Input
              id="vps-domain"
              value={form.domain}
              onChange={set("domain")}
              placeholder="例如 frp.example.com（需解析到 VPS 地址）"
            />
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="vps-ssh-pass">SSH 密码{s?.ssh_password_set ? "（已保存，留空不变）" : ""}</Label>
            <div className="flex gap-2">
              <Input
                id="vps-ssh-pass"
                type="password"
                value={form.ssh_password}
                onChange={set("ssh_password")}
                placeholder={s?.ssh_password_set ? "••••••••" : "SSH 登录密码（与私钥可同时填写）"}
                autoComplete="new-password"
              />
              {s?.ssh_password_set && (
                <Button variant="outline" size="sm" onClick={() => void clearSecret("password")} disabled={clearing}>
                  <RefreshCwIcon className={clearing ? "size-3.5 animate-spin" : "size-3.5"} /> 清除
                </Button>
              )}
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="vps-label">备注 / 标签（可选）</Label>
            <Input id="vps-label" value={form.label} onChange={set("label")} placeholder="例如 阿里云-HK / 测试 VPS" />
          </div>
        </div>

        <div className="grid gap-1.5">
          <div className="flex items-center justify-between">
            <Label htmlFor="vps-ssh-key" className="flex items-center gap-1.5">
              <KeyRoundIcon className="size-3.5" />
              SSH 私钥（可选{s?.ssh_key_set ? "，已保存，留空不变" : ""}）
            </Label>
            {s?.ssh_key_set && (
              <Button variant="outline" size="sm" onClick={() => void clearSecret("key")} disabled={clearing}>
                清除私钥
              </Button>
            )}
          </div>
          <Textarea
            id="vps-ssh-key"
            value={form.ssh_key}
            onChange={set("ssh_key")}
            placeholder={
              s?.ssh_key_set
                ? "已保存私钥，留空保持不变（粘贴新私钥可覆盖）"
                : "-----BEGIN OPENSSH PRIVATE KEY-----（与密码二选一或同时填写）"
            }
            className="min-h-20 font-mono text-xs"
            autoComplete="off"
          />
        </div>

        <div className="text-muted-foreground text-xs">
          复用范围：<b>FRP 反向代理</b>（frps 部署与默认域名）、<b>C2 出口</b>（未单独选择模式时自动以 ssh 模式经该 VPS
          建反向隧道，回连 LHOST 取 VPS 地址）、<b>渗透工具</b>（web.jndi、pentest.tunnel.listener、 pentest.tunnel.frp
          留空参数自动回填；若目标 VPS 的 sshd 需对外监听反向端口，请确认 AllowTcpForwarding 与 GatewayPorts 已开启）。
        </div>

        <div>
          <Button onClick={() => void save()} disabled={busy}>
            {busy ? "保存中…" : "保存 VPS 配置"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
