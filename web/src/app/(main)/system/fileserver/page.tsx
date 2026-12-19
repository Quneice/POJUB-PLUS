"use client";

import * as React from "react";

import {
  CopyIcon,
  DownloadIcon,
  FileDownIcon,
  PlayIcon,
  RefreshCwIcon,
  SaveIcon,
  ServerIcon,
  SquareIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { buildDownloadCommands } from "@/lib/file-server-commands";
import type { FileServerBuiltinItem, FileServerFile, FileServerProtoStatus, FileServerStatus } from "@/lib/types";

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function describeError(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

function protoLabel(p: FileServerProtoStatus): string {
  if (p.running) return "监听中";
  if (p.enabled) return "未启动";
  return "已禁用";
}

function errText(e?: string): string {
  return e ?? "";
}

export default function FileServerPage() {
  const [status, setStatus] = React.useState<FileServerStatus | null>(null);
  const [files, setFiles] = React.useState<FileServerFile[]>([]);
  const [builtins, setBuiltins] = React.useState<FileServerBuiltinItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [error, setError] = React.useState("");

  const [bindHost, setBindHost] = React.useState("0.0.0.0");
  const [advertiseHost, setAdvertiseHost] = React.useState("");
  const [httpEnabled, setHttpEnabled] = React.useState(true);
  const [httpPort, setHttpPort] = React.useState("18080");
  const [ftpEnabled, setFtpEnabled] = React.useState(true);
  const [ftpPort, setFtpPort] = React.useState("2121");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [selectedFile, setSelectedFile] = React.useState<string | null>(null);
  const uploadRef = React.useRef<HTMLInputElement>(null);

  const applyConfig = React.useCallback((st: FileServerStatus) => {
    const cfg = st.config;
    setBindHost(cfg.bind_host || "0.0.0.0");
    setAdvertiseHost(cfg.advertise_host || "");
    setHttpEnabled(cfg.http_enabled);
    setHttpPort(String(cfg.http_port || 18080));
    setFtpEnabled(cfg.ftp_enabled);
    setFtpPort(String(cfg.ftp_port || 2121));
    setUsername(cfg.username || "");
    setPassword("");
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [st, fl, bi] = await Promise.all([api.fileServerStatus(), api.fileServerFiles(), api.fileServerBuiltin()]);
      setStatus(st);
      applyConfig(st);
      setFiles(fl.files);
      setBuiltins(bi);
      setError("");
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  }, [applyConfig]);

  const reloadFiles = React.useCallback(async () => {
    try {
      const [fl, bi] = await Promise.all([api.fileServerFiles(), api.fileServerBuiltin()]);
      setFiles(fl.files);
      setBuiltins(bi);
    } catch (e) {
      setError(describeError(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const running = Boolean(status?.running);
  const configError = [errText(status?.http.error), errText(status?.ftp.error)].filter(Boolean).join("；");

  const handleSave = async () => {
    setBusy(true);
    try {
      const patch: Parameters<typeof api.fileServerSaveSettings>[0] = {
        bind_host: bindHost.trim(),
        advertise_host: advertiseHost.trim(),
        http_enabled: httpEnabled,
        http_port: Number(httpPort) || 18080,
        ftp_enabled: ftpEnabled,
        ftp_port: Number(ftpPort) || 2121,
        username: username.trim(),
      };
      if (password) patch.password = password;
      const st = await api.fileServerSaveSettings(patch);
      setStatus(st);
      setPassword("");
      toast.success("文件服务器配置已保存");
    } catch (e) {
      toast.error(`保存失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearPassword = async () => {
    setBusy(true);
    try {
      setStatus(await api.fileServerSaveSettings({ clear_password: true }));
      setPassword("");
      toast.success("已清除访问密码");
    } catch (e) {
      toast.error(`清除失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStart = async () => {
    setBusy(true);
    try {
      const st = await api.fileServerStart();
      setStatus(st);
      const errs = [errText(st.http.error), errText(st.ftp.error)].filter(Boolean).join("；");
      if (errs) toast.error(`启动完成但有错误：${errs}`);
      else toast.success("文件服务器已启动");
      await reloadFiles();
    } catch (e) {
      toast.error(`启动失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      setStatus(await api.fileServerStop());
      toast.success("文件服务器已停止");
      await reloadFiles();
    } catch (e) {
      toast.error(`停止失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    setUploading(true);
    try {
      const res = await api.fileServerUpload(Array.from(list));
      if (uploadRef.current) uploadRef.current.value = "";
      toast.success(`已上传 ${res.uploaded.length} 个文件`);
      await reloadFiles();
    } catch (e) {
      toast.error(describeError(e));
    } finally {
      setUploading(false);
    }
  };

  const handleRemove = async (name: string) => {
    setBusy(true);
    try {
      await api.fileServerDelete(name);
      if (selectedFile === name) setSelectedFile(null);
      toast.success(`已删除 ${name}`);
      await reloadFiles();
    } catch (e) {
      toast.error(`删除失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleImportBuiltin = async (name: string) => {
    setBusy(true);
    try {
      await api.fileServerImportBuiltin(name);
      toast.success(`已导入 ${name}`);
      await reloadFiles();
    } catch (e) {
      toast.error(`导入失败：${describeError(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const copyCommand = async (label: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      toast.success(`已复制 ${label}`);
    } catch {
      toast.error("复制失败，请手动选择命令文本");
    }
  };

  const selectedFileObj = files.find((f) => f.name === selectedFile) ?? null;
  const commandGroups = React.useMemo(() => {
    if (!selectedFileObj || !status) return [];
    const httpURL = selectedFileObj.http_urls[0];
    const ftpURL = selectedFileObj.ftp_urls[0];
    return buildDownloadCommands({
      fileName: selectedFileObj.name,
      httpURL,
      ftpURL,
      username: status.config.username,
      password: status.config.password_set ? password : "",
    });
  }, [selectedFileObj, status, password]);

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold">
            <FileDownIcon className="size-5" /> 文件下载服务
          </h1>
          <p className="text-muted-foreground text-xs">
            内置 HTTP / FTP 文件服务器：把 frp、fscan、木马等文件放到共享目录，供目标用
            wget/curl/PowerShell/certutil/ftp 下载；共享目录位于工作空间隔离根之外（
            <code className="font-mono">{status?.root || "…"}</code>），访问密码仅保存加盐哈希。
          </p>
        </div>
        <Badge variant={running ? "default" : "outline"}>{running ? "运行中" : "已停止"}</Badge>
      </header>

      {error && <p className="bg-destructive/10 text-destructive rounded-lg px-3 py-2 text-sm">{error}</p>}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ServerIcon className="size-4" /> 服务配置
              </CardTitle>
              <CardDescription>修改配置并保存；服务运行中保存会自动重启监听。</CardDescription>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" size="sm" onClick={() => void handleSave()} disabled={busy}>
                <SaveIcon className="size-3.5" /> 保存配置
              </Button>
              <Button size="sm" onClick={() => void handleStart()} disabled={busy || running || loading}>
                <PlayIcon className="size-3.5" /> 启动服务
              </Button>
              <Button variant="outline" size="sm" onClick={() => void handleStop()} disabled={busy || !running}>
                <SquareIcon className="size-3.5" /> 停止服务
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
            <div className="grid gap-1.5">
              <Label htmlFor="fs-bind-host">监听地址</Label>
              <Input
                id="fs-bind-host"
                className="font-mono"
                value={bindHost}
                placeholder="0.0.0.0"
                onChange={(e) => setBindHost(e.target.value)}
              />
              <span className="text-muted-foreground text-[11px]">0.0.0.0 监听全部网卡（局域网 / 云端）</span>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="fs-advertise-host">对外公告地址</Label>
              <Input
                id="fs-advertise-host"
                className="font-mono"
                value={advertiseHost}
                placeholder="留空自动；云端填公网 IP / 域名"
                onChange={(e) => setAdvertiseHost(e.target.value)}
              />
              <span className="text-muted-foreground text-[11px]">用于生成目标可访问的下载 URL</span>
            </div>
            <div className="grid gap-2">
              <Label className="flex items-center gap-2">
                <Switch checked={httpEnabled} onCheckedChange={setHttpEnabled} /> 启用 HTTP 下载
              </Label>
              <div className="grid gap-1">
                <Label htmlFor="fs-http-port" className="text-[11px]">
                  HTTP 端口
                </Label>
                <Input
                  id="fs-http-port"
                  className="font-mono"
                  type="number"
                  min={1}
                  max={65535}
                  value={httpPort}
                  onChange={(e) => setHttpPort(e.target.value)}
                />
              </div>
            </div>
            <div className="grid gap-2">
              <Label className="flex items-center gap-2">
                <Switch checked={ftpEnabled} onCheckedChange={setFtpEnabled} /> 启用 FTP 下载
              </Label>
              <div className="grid gap-1">
                <Label htmlFor="fs-ftp-port" className="text-[11px]">
                  FTP 端口
                </Label>
                <Input
                  id="fs-ftp-port"
                  className="font-mono"
                  type="number"
                  min={1}
                  max={65535}
                  value={ftpPort}
                  onChange={(e) => setFtpPort(e.target.value)}
                />
              </div>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="fs-username">访问用户名（可选）</Label>
              <Input
                id="fs-username"
                className="font-mono"
                value={username}
                placeholder="留空 = 匿名访问"
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="fs-password">访问密码（可选）</Label>
              <Input
                id="fs-password"
                className="font-mono"
                type="password"
                autoComplete="new-password"
                value={password}
                placeholder={status?.config.password_set ? "已保存（留空保持不变）" : "留空 = 不启用认证"}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <div className="flex items-end">
              {status?.config.password_set && (
                <Button variant="outline" size="sm" onClick={() => void handleClearPassword()} disabled={busy}>
                  清除已保存密码
                </Button>
              )}
            </div>
            <div className="text-muted-foreground flex items-end text-[11px]">
              共享目录：<code className="ml-1 font-mono break-all">{status?.root || "—"}</code>
            </div>
          </div>
          {configError && (
            <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              {configError}
            </p>
          )}
        </CardContent>
      </Card>

      {status && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">服务地址</CardTitle>
            <CardDescription>
              当前对外地址：{status.addresses.length ? status.addresses.join("、") : "—"}
              {status.detected_addresses.length ? `（本机网卡：${status.detected_addresses.join("、")}）` : ""}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 md:grid-cols-2">
            {[status.http, status.ftp].map((proto, idx) => (
              <div key={idx === 0 ? "http" : "ftp"} className="rounded-lg border p-3">
                <div className="mb-1 flex items-center justify-between text-xs">
                  <span className="font-medium">{idx === 0 ? "HTTP" : "FTP"}</span>
                  <Badge variant={proto.running ? "default" : "outline"}>{protoLabel(proto)}</Badge>
                </div>
                {proto.running ? (
                  <div className="space-y-1">
                    {proto.urls.map((u) => (
                      <code key={u} className="bg-muted block rounded px-2 py-1 font-mono text-[11px] break-all">
                        {u}
                      </code>
                    ))}
                  </div>
                ) : (
                  <p className="text-muted-foreground text-[11px]">端口 {proto.port}</p>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="text-sm">内置文件</CardTitle>
              <CardDescription className="text-[11px]">
                一键导入本机缓存的 frp 二进制（data/frp）与 fscan（POJUN_FSCAN_PATH / 程序目录 /
                PATH）；也可直接上传任意文件。
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={() => void reloadFiles()}>
              <RefreshCwIcon className="size-3.5" /> 刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {builtins.length === 0 && <p className="text-muted-foreground text-xs">暂无内置文件</p>}
          {builtins.map((item) => (
            <div
              key={item.name}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2"
            >
              <div className="min-w-0">
                <p className="text-sm">
                  {item.label}
                  {item.size > 0 && <span className="text-muted-foreground ml-2 text-xs">{fmtBytes(item.size)}</span>}
                </p>
                <p className="text-muted-foreground truncate font-mono text-[11px]">
                  {item.source} · {item.name}
                  {item.note ? ` · ${item.note}` : ""}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {item.imported && <Badge variant="default">已导入</Badge>}
                <Button
                  variant="outline"
                  size="sm"
                  disabled={!item.available || item.imported || busy}
                  onClick={() => void handleImportBuiltin(item.name)}
                >
                  <DownloadIcon className="size-3.5" /> {item.imported ? "已导入" : "导入"}
                </Button>
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-sm">共享文件</CardTitle>
              <CardDescription className="text-[11px]">
                单层扁平共享目录；点击「下载命令」生成目标机可直接执行的命令（含访问认证时自动带入）。
              </CardDescription>
            </div>
            <div>
              <Button variant="outline" size="sm" onClick={() => uploadRef.current?.click()} disabled={uploading}>
                <UploadIcon className="size-3.5" /> {uploading ? "上传中…" : "上传文件"}
              </Button>
              <input
                ref={uploadRef}
                type="file"
                multiple
                className="hidden"
                aria-label="上传文件"
                onChange={(e) => void handleUpload(e.target.files)}
              />
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {files.length === 0 ? (
            <p className="text-muted-foreground text-xs">暂无共享文件，请上传或从内置文件导入。</p>
          ) : (
            files.map((file) => (
              <div key={file.name} className="rounded-lg border">
                <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                  <div className="min-w-0">
                    <p className="truncate font-mono text-sm">{file.name}</p>
                    <p className="text-muted-foreground text-[11px]">
                      {fmtBytes(file.size)}
                      {file.mtime > 0 ? ` · ${new Date(file.mtime).toLocaleString()}` : ""}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setSelectedFile(selectedFile === file.name ? null : file.name)}
                    >
                      <DownloadIcon className="size-3.5" /> {selectedFile === file.name ? "收起命令" : "下载命令"}
                    </Button>
                    <Button variant="outline" size="sm" disabled={busy} onClick={() => void handleRemove(file.name)}>
                      <Trash2Icon className="size-3.5" /> 删除
                    </Button>
                  </div>
                </div>
                {selectedFile === file.name && (
                  <div className="flex flex-col gap-3 border-t px-3 py-3">
                    {commandGroups.length === 0 && (
                      <p className="text-muted-foreground text-xs">请先启动 HTTP 或 FTP 下载服务。</p>
                    )}
                    {commandGroups.map((group) => (
                      <div key={group.title}>
                        <p className="mb-1.5 text-xs font-medium">{group.title}</p>
                        <div className="space-y-1.5">
                          {group.items.map((item) => (
                            <div key={item.label} className="bg-muted/40 rounded p-2">
                              <div className="mb-1 flex items-center justify-between">
                                <span className="text-muted-foreground text-[11px] font-medium">{item.label}</span>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-6 px-1.5 text-[11px]"
                                  onClick={() => void copyCommand(`${group.title} ${item.label}`, item.command)}
                                >
                                  <CopyIcon className="size-3" /> 复制
                                </Button>
                              </div>
                              <code className="block font-mono text-[11px] break-all select-all">{item.command}</code>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                    {status?.config.username && status.config.password_set && !password && (
                      <p className="text-[11px] text-amber-600 dark:text-amber-400">
                        已启用访问认证；命令中的 &lt;PASSWORD&gt;
                        请替换为实际密码（在上方「访问密码」输入后命令会自动带入，仅用于前端生成命令，不写入数据库）。
                      </p>
                    )}
                  </div>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
