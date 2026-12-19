"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  FileUpIcon,
  PlayIcon,
  SquareIcon,
  TerminalIcon,
  UploadCloudIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { CmdUploadInfo, CmdUploadJob, CmdUploadMethodSpec, CmdUploadResult } from "@/lib/types";

const FALLBACK_METHODS: CmdUploadMethodSpec[] = [
  { name: "auto", label: "自动选择（推荐）", os: "any", download: false },
  { name: "wget", label: "wget 下载（Linux）", os: "linux", download: true },
  { name: "curl", label: "curl 下载", os: "any", download: true },
  { name: "echo_base64", label: "echo/printf 写入 base64（Linux）", os: "linux", download: false },
  { name: "certutil_base64", label: "echo + certutil 解码写入（Windows）", os: "windows", download: false },
];

const REQUEST_PLACEHOLDER = `POST /upload/shell.php HTTP/1.1
Host: 10.7.10.145:8080
Content-Type: application/x-www-form-urlencoded

cmd={{cmd}}`;

function describeError(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function jobStatusLabel(s: string): string {
  switch (s) {
    case "running":
      return "执行中";
    case "success":
      return "上传成功";
    case "failed":
      return "上传失败";
    case "cancelled":
      return "已取消";
    default:
      return s;
  }
}

function jobStatusVariant(s: string): "default" | "secondary" | "outline" | "destructive" {
  switch (s) {
    case "success":
      return "default";
    case "failed":
      return "destructive";
    case "cancelled":
      return "outline";
    default:
      return "secondary";
  }
}

function stepDotClass(status: string): string {
  if (status === "ok") return "bg-emerald-500";
  if (status === "failed") return "bg-rose-500";
  return "bg-muted-foreground";
}

function resultHeadline(result: CmdUploadResult): string {
  if (!result.success) return "上传失败";
  if (result.verified) return "上传成功并已校验";
  return "上传命令已执行（未校验）";
}

function JobResultView({ result }: { result: CmdUploadResult }) {
  return (
    <div className="mt-3 flex flex-col gap-3">
      <div
        className={`flex flex-wrap items-center gap-2 rounded-lg border px-3 py-2 text-sm ${
          result.success
            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
            : "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-400"
        }`}
      >
        {result.success ? <CheckCircle2Icon className="size-4" /> : <XCircleIcon className="size-4" />}
        <strong>{resultHeadline(result)}</strong>
        {result.message && <span>{result.message}</span>}
        {result.error && <span>{result.error}</span>}
      </div>

      <div className="grid gap-2 text-xs md:grid-cols-2 xl:grid-cols-4">
        <div className="bg-muted/40 rounded-lg px-3 py-2">
          <div className="text-muted-foreground">方案 / 系统</div>
          <div className="mt-0.5 font-mono">
            {result.method ?? "-"} / {result.os ?? "-"}
          </div>
        </div>
        <div className="bg-muted/40 rounded-lg px-3 py-2">
          <div className="text-muted-foreground">命令回显</div>
          <div className="mt-0.5">{result.echo_capable ? "支持回显" : "无回显（盲执行）"}</div>
        </div>
        <div className="bg-muted/40 rounded-lg px-3 py-2">
          <div className="text-muted-foreground">远程路径</div>
          <div className="mt-0.5 font-mono break-all">{result.remote_path}</div>
        </div>
        <div className="bg-muted/40 rounded-lg px-3 py-2">
          <div className="text-muted-foreground">文件大小</div>
          <div className="mt-0.5">
            {fmtBytes(result.file_size)}（{result.file_size} B）
          </div>
        </div>
      </div>

      {result.sha256 && (
        <div className="text-muted-foreground text-xs">
          SHA-256：<span className="font-mono break-all">{result.sha256}</span>
        </div>
      )}
      {result.download_url && (
        <div className="text-muted-foreground text-xs break-all">
          远程下载地址：<span className="font-mono">{result.download_url}</span>
        </div>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="space-y-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          {result.warnings.map((w) => (
            <li key={w}>• {w}</li>
          ))}
        </ul>
      )}
      {result.steps.length > 0 && (
        <div className="overflow-hidden rounded-lg border">
          <div className="bg-muted/50 px-3 py-1.5 text-xs font-semibold">执行步骤（{result.steps.length}）</div>
          <div className="max-h-80 divide-y overflow-y-auto">
            {result.steps.map((step) => (
              <div key={`${step.title}|${step.command ?? ""}`} className="px-3 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className={`inline-block size-1.5 rounded-full ${stepDotClass(step.status)}`} />
                  <span className="font-medium">{step.title}</span>
                  {step.detail && <span className="text-muted-foreground">{step.detail}</span>}
                </div>
                {step.command && (
                  <div className="mt-1 rounded bg-slate-950/90 px-2 py-1 font-mono text-[11px] break-all text-slate-200">
                    {step.command}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function CmdUploadPage() {
  const [info, setInfo] = React.useState<CmdUploadInfo | null>(null);
  const [infoError, setInfoError] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [remotePath, setRemotePath] = React.useState("");
  const [rawRequest, setRawRequest] = React.useState("");
  const [marker, setMarker] = React.useState("{{cmd}}");
  const [encoding, setEncoding] = React.useState("auto");
  const [scheme, setScheme] = React.useState("http");
  const [downloadUrl, setDownloadUrl] = React.useState("");
  const [os, setOs] = React.useState("auto");
  const [method, setMethod] = React.useState("auto");
  const [timeoutSec, setTimeoutSec] = React.useState("15");
  const [chunkSize, setChunkSize] = React.useState("1200");
  const [verify, setVerify] = React.useState(true);
  const [cleanup, setCleanup] = React.useState(true);
  const [insecureSkipVerify, setInsecureSkipVerify] = React.useState(true);
  const [useProxy, setUseProxy] = React.useState(true);
  const [submitting, setSubmitting] = React.useState(false);
  const [submitError, setSubmitError] = React.useState("");
  const [jobId, setJobId] = React.useState("");
  const [job, setJob] = React.useState<CmdUploadJob | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const inf = await api.cmdUploadInfo();
        if (cancelled) return;
        setInfo(inf);
        if (inf.marker) setMarker(inf.marker);
        if (inf.default_options) {
          setScheme(inf.default_options.scheme);
          setEncoding(inf.default_options.encoding);
          setOs(inf.default_options.os);
          setMethod(inf.default_options.method);
          setTimeoutSec(String(Math.max(1, Math.round(inf.default_options.timeout_ms / 1000))));
          setChunkSize(String(inf.default_options.chunk_size));
          setVerify(inf.default_options.verify);
          setCleanup(inf.default_options.cleanup);
          setInsecureSkipVerify(inf.default_options.insecure_skip_verify);
          setUseProxy(inf.default_options.use_proxy);
        }
        setInfoError("");
      } catch (e) {
        if (!cancelled) setInfoError(describeError(e));
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  React.useEffect(() => {
    if (!jobId) return;
    let stopped = false;
    const tick = async () => {
      try {
        const j = await api.cmdUploadJob(jobId);
        if (stopped) return;
        setJob(j);
        if (j.status !== "running") window.clearInterval(timer);
      } catch (e) {
        if (!stopped) setSubmitError(describeError(e));
      }
    };
    const timer = window.setInterval(() => void tick(), 500);
    void tick();
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [jobId]);

  const methods = info?.methods && info.methods.length > 0 ? info.methods : FALLBACK_METHODS;
  const downloadMethods = methods.filter((m) => m.download);
  const inlineMethods = methods.filter((m) => !m.download && m.name !== "auto");
  const selectedSpec = methods.find((m) => m.name === method);
  const running = submitting || job?.status === "running";
  const pct = job && job.total > 0 ? Math.min(100, Math.round((job.current / job.total) * 100)) : 0;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError("");
    if (!Number.isInteger(Number(taskId)) || Number(taskId) <= 0) {
      setSubmitError("请填写任务 ID（平台会校验请求目标与下载地址都在该任务的授权 scope 内）");
      return;
    }
    if (!file) {
      setSubmitError("请选择待上传文件");
      return;
    }
    if (!remotePath.trim()) {
      setSubmitError("请填写远程保存路径");
      return;
    }
    if (!rawRequest.trim()) {
      setSubmitError("请粘贴原始 HTTP 请求包");
      return;
    }
    setSubmitting(true);
    try {
      const fields: Record<string, string> = {
        task_id: String(Number(taskId)),
        raw_request: rawRequest,
        remote_path: remotePath.trim(),
        marker: marker.trim() || "{{cmd}}",
        encoding,
        scheme,
        download_url: downloadUrl.trim(),
        os,
        method,
        timeout_ms: String(Math.max(1, Number(timeoutSec) || 15) * 1000),
        chunk_size: chunkSize,
        verify: String(verify),
        cleanup: String(cleanup),
        insecure_skip_verify: String(insecureSkipVerify),
        use_proxy: String(useProxy),
      };
      const res = await api.cmdUploadRun(fields, file);
      setJobId(res.job_id);
      setJob({
        id: res.job_id,
        status: "running",
        phase: "init",
        current: 0,
        total: 0,
        message: "任务已创建，等待执行",
        logs: [],
        started_at: new Date().toISOString(),
      });
    } catch (err) {
      setSubmitError(describeError(err));
      toast.error(describeError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancel = async () => {
    if (!jobId) return;
    try {
      await api.cmdUploadCancel(jobId);
      toast.success("已请求取消任务");
    } catch (e) {
      toast.error(describeError(e));
    }
  };

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold">
            <UploadCloudIcon className="size-5" /> 命令执行上传文件
          </h1>
          <p className="text-muted-foreground mt-1 max-w-4xl text-xs">
            目标存在命令执行（RCE / 命令马）但不能直接上传文件时使用：粘贴原始 HTTP 请求包，把命令执行点用标记符号（默认{" "}
            <code className="font-mono">{"{{cmd}}"}</code>
            ）框起来，填写远程保存路径并选择文件（支持一句话木马、脚本、exe
            等任意文件），系统会自动把标记替换为上传命令并反复请求完成上传。远程下载方案需要提供目标可访问的下载地址并在目标侧先检测连通性；内联写入方案无需目标出网。
          </p>
        </div>
        <Badge variant="outline">必须绑定任务 · scope 硬校验</Badge>
      </header>

      {infoError && (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          工具信息加载失败（将使用默认选项）：{infoError}
        </p>
      )}

      <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-3">
        <div className="grid gap-3 xl:grid-cols-2">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">上传目标</CardTitle>
              <CardDescription className="text-[11px]">
                请求包目标与下载地址会先按任务 scope 校验（fail-closed）；越界直接拒绝并记录 scope_violations。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="grid gap-1.5">
                <Label htmlFor="cmd-upload-task-id">任务 ID（必填）</Label>
                <Input
                  id="cmd-upload-task-id"
                  value={taskId}
                  disabled={running}
                  onChange={(e) => setTaskId(e.target.value)}
                  placeholder="例如 12（仅未结束的任务）"
                  inputMode="numeric"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cmd-upload-file">待上传文件（任意文件，含 exe / 一句话木马）</Label>
                <input
                  ref={fileInputRef}
                  id="cmd-upload-file"
                  type="file"
                  disabled={running}
                  onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                  className="file:text-foreground text-muted-foreground block w-full text-xs file:mr-2 file:rounded file:border-0 file:bg-muted file:px-2 file:py-1 file:text-xs"
                />
                {file && (
                  <div className="text-muted-foreground text-[11px]">
                    已选择：<span className="font-mono">{file.name}</span>（{fmtBytes(file.size)}）
                    {file.size > (info?.max_file_size ?? 128 << 20) && (
                      <span className="text-destructive ml-1">超过大小限制</span>
                    )}
                  </div>
                )}
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cmd-upload-remote-path">远程保存路径（目标主机上的完整文件路径）</Label>
                <Input
                  id="cmd-upload-remote-path"
                  value={remotePath}
                  disabled={running}
                  onChange={(e) => setRemotePath(e.target.value)}
                  placeholder="/tmp/shell.php 或 C:\Temp\tool.exe"
                  className="font-mono text-xs"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cmd-upload-download-url">
                  远程下载地址（download_url，使用 wget / curl / PowerShell 等下载方案时必填）
                </Label>
                <Input
                  id="cmd-upload-download-url"
                  value={downloadUrl}
                  disabled={running}
                  onChange={(e) => setDownloadUrl(e.target.value)}
                  placeholder="http://<目标可访问的地址>/shell.php 或 http://.../tool.exe"
                  className="font-mono text-xs"
                />
                <p className="text-muted-foreground text-[11px]">
                  可把文件放到「文件下载服务」获取地址（平台文件下载服务的对外地址自动放行），或使用任务 scope
                  内的主机地址。下载前会先在目标侧检测该地址连通性，不可达则跳过下载方案。留空时自动模式只使用内联写入方案。
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">上传方案</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="grid gap-3 md:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor="cmd-upload-os">目标系统</Label>
                  <Select value={os} onValueChange={setOs} disabled={running}>
                    <SelectTrigger id="cmd-upload-os">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">自动探测</SelectItem>
                      <SelectItem value="linux">Linux / Unix</SelectItem>
                      <SelectItem value="windows">Windows</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="cmd-upload-method">上传方案</Label>
                  <Select value={method} onValueChange={setMethod} disabled={running}>
                    <SelectTrigger id="cmd-upload-method">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">自动选择（推荐）</SelectItem>
                      {downloadMethods.map((m) => (
                        <SelectItem key={m.name} value={m.name}>
                          {m.label}
                        </SelectItem>
                      ))}
                      {inlineMethods.map((m) => (
                        <SelectItem key={m.name} value={m.name}>
                          {m.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selectedSpec?.description && (
                    <p className="text-muted-foreground text-[11px]">{selectedSpec.description}</p>
                  )}
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="cmd-upload-encoding">命令替换编码</Label>
                  <Select value={encoding} onValueChange={setEncoding} disabled={running}>
                    <SelectTrigger id="cmd-upload-encoding">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">自动（按标记位置判断）</SelectItem>
                      <SelectItem value="url">URL 编码（表单 / Query）</SelectItem>
                      <SelectItem value="raw">原始文本</SelectItem>
                      <SelectItem value="json">JSON 字符串转义</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="cmd-upload-scheme">协议（请求行为相对路径时使用）</Label>
                  <Select value={scheme} onValueChange={setScheme} disabled={running}>
                    <SelectTrigger id="cmd-upload-scheme">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http">HTTP</SelectItem>
                      <SelectItem value="https">HTTPS</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="rounded-lg border p-3">
                <p className="mb-2 text-xs font-medium">高级选项</p>
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor="cmd-upload-timeout">单次请求超时（秒）</Label>
                    <Input
                      id="cmd-upload-timeout"
                      type="number"
                      min={1}
                      value={timeoutSec}
                      disabled={running}
                      onChange={(e) => setTimeoutSec(e.target.value)}
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="cmd-upload-chunk">内联分片大小（字符，64-4000）</Label>
                    <Input
                      id="cmd-upload-chunk"
                      type="number"
                      min={64}
                      max={4000}
                      value={chunkSize}
                      disabled={running}
                      onChange={(e) => setChunkSize(e.target.value)}
                    />
                  </div>
                </div>
                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-xs">
                  <Label className="flex items-center gap-1.5 font-normal">
                    <Switch checked={verify} onCheckedChange={setVerify} disabled={running} /> 上传后校验（需命令回显）
                  </Label>
                  <Label className="flex items-center gap-1.5 font-normal">
                    <Switch checked={cleanup} onCheckedChange={setCleanup} disabled={running} /> 清理远程临时 .b64 文件
                  </Label>
                  <Label className="flex items-center gap-1.5 font-normal">
                    <Switch checked={insecureSkipVerify} onCheckedChange={setInsecureSkipVerify} disabled={running} />{" "}
                    忽略 HTTPS 证书错误
                  </Label>
                  <Label className="flex items-center gap-1.5 font-normal">
                    <Switch checked={useProxy} onCheckedChange={setUseProxy} disabled={running} /> 使用平台出口代理
                  </Label>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <TerminalIcon className="size-3.5" /> 原始 HTTP 请求包
              </CardTitle>
              <div className="flex items-center gap-2 text-xs">
                <Label htmlFor="cmd-upload-marker" className="text-muted-foreground font-normal">
                  命令执行点标记
                </Label>
                <Input
                  id="cmd-upload-marker"
                  className="h-7 w-28 font-mono text-xs"
                  value={marker}
                  disabled={running}
                  onChange={(e) => setMarker(e.target.value)}
                />
              </div>
            </div>
            <CardDescription className="text-[11px]">
              把请求包里要执行命令的位置用标记符号框起来（默认 <code className="font-mono">{"{{cmd}}"}</code>，例如{" "}
              <code className="font-mono">cmd={"{{cmd}}"}</code> 或{" "}
              <code className="font-mono">"cmd":"{"{{cmd}}"}"</code>
              ），工具会把每个上传命令替换进该位置后发送。请求行相对路径时按 Host 头与上方协议拼接 URL。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Textarea
              id="cmd-upload-raw-request"
              className="min-h-[220px] font-mono text-xs leading-5"
              value={rawRequest}
              disabled={running}
              onChange={(e) => setRawRequest(e.target.value)}
              placeholder={REQUEST_PLACEHOLDER}
              spellCheck={false}
              aria-label="原始 HTTP 请求包"
            />
          </CardContent>
        </Card>

        {submitError && (
          <p className="border-rose-500/30 bg-rose-500/10 rounded-md border px-3 py-2 text-sm text-rose-700 dark:text-rose-400">
            {submitError}
          </p>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={running}>
            {running ? (
              <>
                <PlayIcon className="size-4 animate-pulse" /> 上传中…
              </>
            ) : (
              <>
                <FileUpIcon className="size-4" /> 开始自动上传
              </>
            )}
          </Button>
          {job?.status === "running" && (
            <Button type="button" variant="outline" onClick={() => void handleCancel()}>
              <SquareIcon className="size-3.5" /> 取消任务
            </Button>
          )}
          {method === "auto" && !downloadUrl.trim() && (
            <span className="flex items-center gap-1 text-xs text-amber-600 dark:text-amber-400">
              <AlertTriangleIcon className="size-3.5" /> 未填写远程下载地址：自动模式将只使用内联写入方案
            </span>
          )}
        </div>
      </form>

      {job && (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <CardTitle className="text-sm">上传任务</CardTitle>
                <Badge variant={jobStatusVariant(job.status)}>{jobStatusLabel(job.status)}</Badge>
                {job.phase && <span className="text-muted-foreground text-xs">{job.phase}</span>}
                {job.total > 0 && (
                  <span className="text-muted-foreground text-xs">
                    {job.current}/{job.total}
                  </span>
                )}
              </div>
              <span className="text-muted-foreground font-mono text-[11px]">{job.id}</span>
            </div>
          </CardHeader>
          <CardContent>
            {job.status === "running" && (
              <div className="mt-1">
                <div className="bg-muted h-1.5 w-full overflow-hidden rounded-full">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all"
                    style={{ width: `${job.total > 0 ? pct : 35}%` }}
                  />
                </div>
                {job.message && <div className="text-muted-foreground mt-1 text-xs">{job.message}</div>}
              </div>
            )}
            {job.status !== "running" && job.message && (
              <div className="text-muted-foreground mt-2 text-xs">{job.message}</div>
            )}

            {job.result && <JobResultView result={job.result} />}

            <div className="mt-3">
              <div className="text-muted-foreground text-xs font-medium">实时日志</div>
              <pre className="mt-1 max-h-64 overflow-auto rounded-lg bg-slate-950 px-3 py-2 font-mono text-[11px] leading-5 break-all whitespace-pre-wrap text-slate-200">
                {(job.logs ?? []).length > 0 ? (job.logs ?? []).join("\n") : "等待日志输出…"}
              </pre>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
