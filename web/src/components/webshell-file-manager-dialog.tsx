"use client";

import * as React from "react";

import {
  ArrowUpIcon,
  DownloadIcon,
  FileIcon,
  FolderIcon,
  FolderPlusIcon,
  Loader2Icon,
  PencilIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { WebShellFileEntry, WebShellRow } from "@/lib/types";

// 9：Webshell 文件管理（列表/读取/下载/写入/编辑/上传分片/新建目录/重命名/删除）。
// 上传按 512KB 分片 append，单文件上限 128MB；后端单次请求体上限 16MB、单次解码
// 上限 8MB（12MB 的 base64 也超限，所以 512KB 分片安全）。
const UPLOAD_CHUNK = 512 * 1024;
const MAX_UPLOAD_FILE = 128 * 1024 * 1024;
const PREVIEW_MAX = 512 * 1024;

function joinPath(dir: string, name: string): string {
  if (!dir || dir === "/") return `/${name}`;
  return `${dir.replace(/\/+$/, "")}/${name}`;
}

function parentPath(dir: string): string {
  const clean = (dir || "/").replace(/\/+$/, "") || "/";
  if (clean === "/") return "/";
  const idx = clean.lastIndexOf("/");
  return idx <= 0 ? "/" : clean.slice(0, idx);
}

function bytesToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function FilePreviewBody({ preview }: { preview: { content: string; encoding: string; truncated?: boolean } }) {
  if (preview.encoding === "utf8") {
    return (
      <pre className="min-h-[36vh] flex-1 overflow-auto rounded bg-muted/30 p-2 font-mono text-xs whitespace-pre-wrap">
        {preview.content || "（空文件）"}
        {preview.truncated ? "\n…（已截断，仅预览前 512KB）" : ""}
      </pre>
    );
  }
  return (
    <div className="space-y-2 text-xs text-muted-foreground">
      <p>二进制文件（base64 预览，最多 512KB）：</p>
      <pre className="max-h-[32vh] overflow-auto rounded bg-muted/30 p-2 font-mono break-all whitespace-pre-wrap">
        {preview.content.slice(0, 8000)}
      </pre>
    </div>
  );
}

export function WebshellFileManagerDialog({
  shell,
  open,
  onOpenChange,
}: {
  shell: WebShellRow | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [path, setPath] = React.useState("/");
  const [pathInput, setPathInput] = React.useState("/");
  const [entries, setEntries] = React.useState<WebShellFileEntry[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState("");
  const [error, setError] = React.useState("");
  const [preview, setPreview] = React.useState<{
    path: string;
    content: string;
    encoding: string;
    truncated?: boolean;
  } | null>(null);
  const [editor, setEditor] = React.useState<{ path: string; content: string } | null>(null);
  const [writeOpen, setWriteOpen] = React.useState(false);
  const [writePath, setWritePath] = React.useState("");
  const [writeContent, setWriteContent] = React.useState("");
  const [renameTarget, setRenameTarget] = React.useState<WebShellFileEntry | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [mkdirName, setMkdirName] = React.useState("");
  const uploadRef = React.useRef<HTMLInputElement>(null);

  const shellId = shell?.id ?? 0;

  const load = React.useCallback(
    async (dir: string) => {
      if (!shellId) return;
      setLoading(true);
      setError("");
      try {
        const r = await api.webshellFileop(shellId, { op: "list", path: dir });
        setEntries(r.entries ?? r.items ?? []);
        setPath(r.path || dir);
        setPathInput(r.path || dir);
      } catch (e) {
        setEntries([]);
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setLoading(false);
      }
    },
    [shellId],
  );

  React.useEffect(() => {
    if (open && shellId) {
      setPreview(null);
      setEditor(null);
      const start = shell?.path?.trim() || "/";
      // 初始目录：如果落地路径像文件路径则取其父目录，否则直接用该路径。
      const startDir = start !== "/" && /\.[A-Za-z0-9]{1,8}$/.test(start) ? parentPath(start) : start;
      setPath(startDir);
      setPathInput(startDir);
      void load(startDir);
    }
  }, [open, shellId, shell?.path, load]);

  if (!shell) return null;

  const openEntry = (e: WebShellFileEntry) => {
    if (e.is_dir) {
      void load(joinPath(path, e.name));
    } else {
      void readFile(joinPath(path, e.name));
    }
  };

  const readFile = async (p: string) => {
    if (!shellId) return;
    setBusy("read");
    setEditor(null);
    try {
      const r = await api.webshellFileop(shellId, { op: "read", path: p, max: PREVIEW_MAX });
      const encoding = r.encoding || "utf8";
      setPreview({
        path: p,
        content: r.content ?? "",
        encoding,
        truncated: r.truncated,
      });
    } catch (e) {
      toast.error(`读取失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const downloadFile = async (p: string) => {
    if (!shellId) return;
    setBusy("download");
    try {
      const r = await api.webshellFileop(shellId, { op: "download", path: p });
      const b64 = r.data ?? r.content ?? "";
      const bytes = base64ToBytes(b64);
      const blob = new Blob(
        [bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer],
        {
          type: "application/octet-stream",
        },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = r.filename || p.split("/").pop() || "download.bin";
      a.click();
      URL.revokeObjectURL(url);
      if (r.truncated) toast.warning("文件超过 10MB，已下载截断内容");
    } catch (e) {
      toast.error(`下载失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const saveEditor = async () => {
    if (!shellId || !editor) return;
    setBusy("write");
    try {
      const r = await api.webshellFileop(shellId, { op: "write", path: editor.path, content: editor.content });
      toast.success(`已写入 ${r.written ?? r.bytes ?? 0} 字节`);
      setEditor(null);
      void load(path);
      void readFile(editor.path);
    } catch (e) {
      toast.error(`写入失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const writeNewFile = async () => {
    if (!shellId || !writePath.trim()) return;
    const target = writePath.startsWith("/") ? writePath.trim() : joinPath(path, writePath.trim());
    setBusy("write");
    try {
      const r = await api.webshellFileop(shellId, { op: "write", path: target, content: writeContent });
      toast.success(`已写入 ${r.written ?? r.bytes ?? 0} 字节`);
      setWriteOpen(false);
      setWritePath("");
      setWriteContent("");
      void load(path);
    } catch (e) {
      toast.error(`写入失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const uploadFile = async (file: File) => {
    if (!shellId) return;
    if (file.size > MAX_UPLOAD_FILE) {
      toast.error("单文件最大 128MB（请分片上传或换更小的文件）");
      return;
    }
    const target = joinPath(path, file.name);
    setBusy("upload");
    try {
      let written = 0;
      if (file.size === 0) {
        await api.webshellFileop(shellId, { op: "upload", path: target, content: "", append: false });
      } else {
        for (let off = 0; off < file.size; off += UPLOAD_CHUNK) {
          const chunk = await file.slice(off, off + UPLOAD_CHUNK).arrayBuffer();
          await api.webshellFileop(shellId, {
            op: "upload",
            path: target,
            encoding: "base64",
            content: bytesToBase64(chunk),
            append: off > 0,
          });
          written = Math.min(file.size, off + UPLOAD_CHUNK);
        }
      }
      toast.success(
        `上传完成：${file.name}（${formatSize(file.size)}，分片 ${Math.max(1, Math.ceil(file.size / UPLOAD_CHUNK))} 次${written ? "" : ""}）`,
      );
      void load(path);
    } catch (e) {
      toast.error(`上传失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
      if (uploadRef.current) uploadRef.current.value = "";
    }
  };

  const doMkdir = async () => {
    if (!shellId || !mkdirName.trim()) return;
    setBusy("mkdir");
    try {
      await api.webshellFileop(shellId, { op: "mkdir", path: joinPath(path, mkdirName.trim()) });
      toast.success("目录已创建");
      setMkdirOpen(false);
      setMkdirName("");
      void load(path);
    } catch (e) {
      toast.error(`创建失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const doRename = async () => {
    if (!shellId || !renameTarget || !renameValue.trim()) return;
    const src = joinPath(path, renameTarget.name);
    setBusy("rename");
    try {
      await api.webshellFileop(shellId, { op: "rename", src, dst: joinPath(path, renameValue.trim()) });
      toast.success("已重命名");
      setRenameTarget(null);
      setRenameValue("");
      void load(path);
    } catch (e) {
      toast.error(`重命名失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy("");
    }
  };

  const doDelete = async (e: WebShellFileEntry) => {
    if (!shellId) return;
    const p = joinPath(path, e.name);
    if (!window.confirm(`删除 ${p}${e.is_dir ? "（目录递归删除）" : ""}？`)) return;
    setBusy("delete");
    try {
      await api.webshellFileop(shellId, { op: "delete", path: p });
      toast.success("已删除");
      if (preview?.path === p) setPreview(null);
      if (editor?.path === p) setEditor(null);
      void load(path);
    } catch (err) {
      toast.error(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy("");
    }
  };

  const working = !!busy;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-5xl">
        <DialogHeader>
          <DialogTitle>
            文件管理 · WebShell#{shell.id} <span className="text-muted-foreground">{shell.name}</span>
          </DialogTitle>
          <DialogDescription>
            {shell.shell_type ? `${shell.shell_type}/${shell.lang || ""}` : "模板型（不支持文件管理）"} ·
            单次读取/写入分块 512KB，上传自动按 512KB 分片（单文件上限 128MB）。目标文件内容是不可信数据。
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" disabled={working} onClick={() => void load(parentPath(path))}>
            <ArrowUpIcon className="size-3.5" /> 上级
          </Button>
          <Button size="sm" variant="ghost" disabled={working || loading} onClick={() => void load(path)}>
            <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
          </Button>
          <Input
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void load(pathInput || "/");
            }}
            className="min-w-[12rem] flex-1 font-mono text-xs"
            placeholder="/var/www/html"
          />
          <Button size="sm" variant="outline" disabled={working} onClick={() => void load(pathInput || "/")}>
            打开
          </Button>
          <Button size="sm" variant="outline" disabled={working} onClick={() => setWriteOpen(true)}>
            <PencilIcon className="size-3.5" /> 写文件
          </Button>
          <Button size="sm" variant="outline" disabled={working} onClick={() => setMkdirOpen(true)}>
            <FolderPlusIcon className="size-3.5" /> 新建目录
          </Button>
          <Button size="sm" variant="outline" disabled={working} onClick={() => uploadRef.current?.click()}>
            {busy === "upload" ? (
              <Loader2Icon className="size-3.5 animate-spin" />
            ) : (
              <UploadIcon className="size-3.5" />
            )}{" "}
            上传
          </Button>
          <input
            ref={uploadRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void uploadFile(f);
            }}
          />
        </div>

        {error && (
          <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {error}
          </div>
        )}

        <div className="grid max-h-[52vh] gap-3 overflow-hidden lg:grid-cols-2">
          <div className="min-h-0 overflow-auto rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead className="w-20 text-right">大小</TableHead>
                  <TableHead className="w-28 text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && (
                  <TableRow>
                    <TableCell colSpan={3} className="py-6 text-center text-xs text-muted-foreground">
                      <Loader2Icon className="mx-auto size-4 animate-spin" />
                    </TableCell>
                  </TableRow>
                )}
                {!loading && entries.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={3} className="py-6 text-center text-xs text-muted-foreground">
                      目录为空
                    </TableCell>
                  </TableRow>
                )}
                {!loading &&
                  entries.map((e) => (
                    <TableRow key={e.name} className="cursor-pointer" onDoubleClick={() => openEntry(e)}>
                      <TableCell className="max-w-0 text-xs">
                        <button
                          type="button"
                          className="flex w-full items-center gap-1.5 text-left"
                          onClick={() => openEntry(e)}
                        >
                          {e.is_dir ? (
                            <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                          ) : (
                            <FileIcon className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <span className="truncate font-mono">{e.name}</span>
                        </button>
                      </TableCell>
                      <TableCell className="text-right font-mono text-[11px] text-muted-foreground">
                        {e.is_dir ? "—" : formatSize(e.size)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-0.5">
                          {!e.is_dir && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-7"
                              title="下载"
                              disabled={working}
                              onClick={() => void downloadFile(joinPath(path, e.name))}
                            >
                              <DownloadIcon className="size-3.5" />
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7"
                            title="重命名"
                            disabled={working}
                            onClick={() => {
                              setRenameTarget(e);
                              setRenameValue(e.name);
                            }}
                          >
                            <PencilIcon className="size-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7"
                            title="删除"
                            disabled={working}
                            onClick={() => void doDelete(e)}
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
              </TableBody>
            </Table>
          </div>

          <div className="min-h-0 overflow-auto rounded-md border">
            {editor ? (
              <div className="flex h-full flex-col gap-2 p-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs">{editor.path}</span>
                  <div className="flex gap-1">
                    <Button size="sm" variant="outline" onClick={() => setEditor(null)}>
                      取消
                    </Button>
                    <Button size="sm" disabled={working} onClick={() => void saveEditor()}>
                      {busy === "write" ? <Loader2Icon className="size-3.5 animate-spin" /> : null} 保存
                    </Button>
                  </div>
                </div>
                <Textarea
                  value={editor.content}
                  onChange={(e) => setEditor({ ...editor, content: e.target.value })}
                  className="min-h-[36vh] flex-1 font-mono text-xs"
                />
              </div>
            ) : preview ? (
              <div className="flex h-full flex-col gap-2 p-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs">{preview.path}</span>
                  <div className="flex shrink-0 gap-1">
                    {preview.encoding === "utf8" && (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => setEditor({ path: preview.path, content: preview.content })}
                      >
                        <PencilIcon className="size-3.5" /> 编辑
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onClick={() => setPreview(null)}>
                      关闭
                    </Button>
                  </div>
                </div>
                <FilePreviewBody preview={preview} />
              </div>
            ) : (
              <div className="flex h-full min-h-[16rem] items-center justify-center p-4 text-xs text-muted-foreground">
                {busy === "read" ? <Loader2Icon className="size-4 animate-spin" /> : "点击文件查看内容；双击目录进入"}
              </div>
            )}
          </div>
        </div>

        {/* 写文件 */}
        <Dialog open={writeOpen} onOpenChange={setWriteOpen}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>写入文件</DialogTitle>
              <DialogDescription>相对路径基于当前目录；单次写入内容最大 8MB。</DialogDescription>
            </DialogHeader>
            <div className="grid gap-3">
              <div className="space-y-1.5">
                <Label>路径</Label>
                <Input
                  value={writePath}
                  onChange={(e) => setWritePath(e.target.value)}
                  placeholder="notes.txt"
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label>内容</Label>
                <Textarea
                  rows={8}
                  value={writeContent}
                  onChange={(e) => setWriteContent(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setWriteOpen(false)}>
                取消
              </Button>
              <Button disabled={working || !writePath.trim()} onClick={() => void writeNewFile()}>
                {busy === "write" ? <Loader2Icon className="size-4 animate-spin" /> : null} 写入
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* 新建目录 */}
        <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
          <DialogContent className="sm:max-w-sm">
            <DialogHeader>
              <DialogTitle>新建目录</DialogTitle>
            </DialogHeader>
            <div className="space-y-1.5">
              <Label>目录名</Label>
              <Input value={mkdirName} onChange={(e) => setMkdirName(e.target.value)} className="font-mono text-xs" />
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setMkdirOpen(false)}>
                取消
              </Button>
              <Button disabled={working || !mkdirName.trim()} onClick={() => void doMkdir()}>
                创建
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* 重命名 */}
        <Dialog open={!!renameTarget} onOpenChange={(o) => !o && setRenameTarget(null)}>
          <DialogContent className="sm:max-w-sm">
            <DialogHeader>
              <DialogTitle>重命名</DialogTitle>
              <DialogDescription className="font-mono text-xs">{renameTarget?.name}</DialogDescription>
            </DialogHeader>
            <div className="space-y-1.5">
              <Label>新名称</Label>
              <Input
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setRenameTarget(null)}>
                取消
              </Button>
              <Button disabled={working || !renameValue.trim()} onClick={() => void doRename()}>
                重命名
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </DialogContent>
    </Dialog>
  );
}
