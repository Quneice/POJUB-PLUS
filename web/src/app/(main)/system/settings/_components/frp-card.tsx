"use client";

import * as React from "react";

import { NetworkIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { FrpSettings } from "@/lib/types";

type FrpForm = {
  bind_port: string;
  vhost_http_port: string;
  vhost_https_port: string;
  version: string;
  remote_dir: string;
  download_url: string;
  token: string;
};

const EMPTY_FORM: FrpForm = {
  bind_port: "7000",
  vhost_http_port: "8080",
  vhost_https_port: "8443",
  version: "0.69.1",
  remote_dir: "",
  download_url: "",
  token: "",
};

function formFromSettings(s: FrpSettings): FrpForm {
  return {
    bind_port: String(s.bind_port || 7000),
    vhost_http_port: String(s.vhost_http_port || 8080),
    vhost_https_port: String(s.vhost_https_port || 8443),
    version: s.version || "0.69.1",
    remote_dir: s.remote_dir,
    download_url: s.download_url,
    token: "",
  };
}

function intOrUndefined(v: string): number | undefined {
  const n = Number(v.trim());
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : undefined;
}

// 10：FRP 反向代理专属参数卡。
// 公网服务器的地址 / SSH 端口 / 用户 / 密码 / 私钥 / 默认域名统一来自「VPS 服务器」卡片
//（见 VpsCard），这里只保留 FRP 自身端口、版本、安装目录与认证 token。
export function FrpCard() {
  const [settings, setSettings] = React.useState<FrpSettings | null>(null);
  const [form, setForm] = React.useState<FrpForm>(EMPTY_FORM);
  const [busy, setBusy] = React.useState(false);
  const [rotating, setRotating] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const s = await api.frpSettings();
      setSettings(s);
      setForm(formFromSettings(s));
    } catch (e) {
      toast.error(`加载 FRP 配置失败：${String((e as Error)?.message ?? e)}`);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const set = (k: keyof FrpForm) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((prev) => ({ ...prev, [k]: e.target.value }));

  const save = async () => {
    setBusy(true);
    try {
      const body: Parameters<typeof api.saveFrpSettings>[0] = {
        bind_port: intOrUndefined(form.bind_port),
        vhost_http_port: intOrUndefined(form.vhost_http_port),
        vhost_https_port: intOrUndefined(form.vhost_https_port),
        version: form.version.trim(),
        remote_dir: form.remote_dir.trim(),
        download_url: form.download_url.trim(),
      };
      if (form.token.trim() !== "") body.token = form.token.trim();
      const r = await api.saveFrpSettings(body);
      setSettings(r.settings);
      setForm(formFromSettings(r.settings));
      toast.success("FRP 反向代理配置已保存");
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const rotateToken = async () => {
    if (!window.confirm("重新生成 FRP token？所有已部署的 frpc 将无法再连接 frps，需重新部署反向代理。")) return;
    setRotating(true);
    try {
      const r = await api.saveFrpSettings({ clear_token: true });
      setSettings(r.settings);
      setForm((prev) => ({ ...prev, token: "" }));
      toast.success("已清除旧 token；下次部署反向代理时会自动生成新 token 并写入 vault");
    } catch (e) {
      toast.error(`重置失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setRotating(false);
    }
  };

  const s = settings;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <NetworkIcon className="size-4" />
          FRP 反向代理（专属参数）
        </CardTitle>
        <CardDescription>
          在 C2 页「隧道代理 → 反向代理」部署时，平台通过 SSH 在 VPS 服务器安装/启动 frps，生成 frpc.toml 并经 Webshell
          上传到目标后台启动 frpc。公网服务器地址、SSH 凭据与默认自定义域名统一复用上方「VPS 服务器」配置；这里只配置
          FRP 自身端口、版本与认证 token（token 只存凭据保险库，页面不回显明文）。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Badge variant={s?.ssh_host ? "default" : "outline"}>
            VPS 地址：{s?.ssh_host || "未配置（请先在上方保存 VPS 服务器）"}
          </Badge>
          {s?.ssh_host && (
            <Badge variant="secondary">
              SSH {s.ssh_user || "?"}@{s.ssh_host}:{s.ssh_port || 22}
            </Badge>
          )}
          <Badge variant={s?.has_ssh_password ? "default" : "outline"}>
            SSH 密码：{s?.has_ssh_password ? "已配置" : "未配置"}
          </Badge>
          <Badge variant={s?.has_ssh_key ? "default" : "outline"}>
            SSH 私钥：{s?.has_ssh_key ? "已配置" : "未配置"}
          </Badge>
          <Badge variant={s?.has_token ? "default" : "outline"}>
            FRP token：{s?.has_token ? "已配置" : "未配置（首次部署自动生成）"}
          </Badge>
          {s?.custom_domain && <Badge variant="secondary">默认域名：{s.custom_domain}</Badge>}
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <div className="grid gap-1.5">
            <Label htmlFor="frp-bind-port">bind_port（frpc 控制端口）</Label>
            <Input id="frp-bind-port" value={form.bind_port} onChange={set("bind_port")} inputMode="numeric" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="frp-vhost-http">vhost_http_port</Label>
            <Input
              id="frp-vhost-http"
              value={form.vhost_http_port}
              onChange={set("vhost_http_port")}
              inputMode="numeric"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="frp-vhost-https">vhost_https_port</Label>
            <Input
              id="frp-vhost-https"
              value={form.vhost_https_port}
              onChange={set("vhost_https_port")}
              inputMode="numeric"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="frp-version">FRP 版本</Label>
            <Input id="frp-version" value={form.version} onChange={set("version")} placeholder="0.69.1" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="frp-remote-dir">frps 远端安装目录（可选）</Label>
            <Input
              id="frp-remote-dir"
              value={form.remote_dir}
              onChange={set("remote_dir")}
              placeholder="留空默认 ~/.pojun-frp"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="frp-download-url">frp 下载地址模板（可选）</Label>
            <Input
              id="frp-download-url"
              value={form.download_url}
              onChange={set("download_url")}
              placeholder="默认 GitHub Releases；支持 {version}/{os}/{arch}/{ext}"
            />
          </div>
        </div>

        <div className="grid gap-1.5 md:max-w-xl">
          <Label htmlFor="frp-token">
            FRP 认证 token（可选）{s?.has_token ? "· 已保存，留空不变" : "· 留空则首次部署自动生成"}
          </Label>
          <div className="flex gap-2">
            <Input
              id="frp-token"
              type="password"
              value={form.token}
              onChange={set("token")}
              placeholder={s?.has_token ? "••••••••" : "自定义 token（可选）"}
              autoComplete="new-password"
            />
            <Button variant="outline" size="sm" onClick={() => void rotateToken()} disabled={rotating || !s?.has_token}>
              <RefreshCwIcon className={rotating ? "size-3.5 animate-spin" : "size-3.5"} /> 重置
            </Button>
          </div>
        </div>

        <div className="text-muted-foreground text-xs">
          本机按需缓存 frps/frpc 于数据目录 <code>frp/&lt;版本&gt;/&lt;平台&gt;/</code>（也可用环境变量{" "}
          <code>POJUN_FRP_DIR</code> 预置离线包）；frpc 上传到目标临时目录后台运行，停止隧道时自动清理目标文件与进程。
        </div>

        <div>
          <Button onClick={() => void save()} disabled={busy}>
            {busy ? "保存中…" : "保存 FRP 配置"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
