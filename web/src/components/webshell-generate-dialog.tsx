"use client";

import * as React from "react";

import { CopyIcon, DownloadIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { GeneratedWebShell } from "@/lib/types";

// 9：生成平台加密 Webshell（phpenc / jspenc，AES-256-GCM，随机 32 字节密钥）。
// 内容与密钥只在本次生成结果显示，不落盘；密钥须作为该会话的 secret 登记。
export function WebshellGenerateDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [lang, setLang] = React.useState<"php" | "jsp">("php");
  const [obfuscate, setObfuscate] = React.useState(false);
  const [filename, setFilename] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<GeneratedWebShell | null>(null);

  React.useEffect(() => {
    if (!open) {
      setResult(null);
    }
  }, [open]);

  const generate = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const r = await api.webshellGenerate({ lang, obfuscate, filename: filename.trim() || undefined });
      setResult(r.data);
    } catch (e) {
      toast.error(`生成失败：${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const copy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(`${label}已复制`);
    } catch {
      toast.error("复制失败，请手动选择复制");
    }
  };

  const download = () => {
    if (!result) return;
    const blob = new Blob([result.content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = result.filename || (lang === "jsp" ? "shell.jsp" : "shell.php");
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>生成加密 Webshell</DialogTitle>
          <DialogDescription>
            生成 AES-256-GCM 加密的 phpenc / jspenc 马（随机 32 字节密钥）。内容与密钥仅本次可见、平台不落盘；
            登记会话时把密钥填入 secret（shell_type 选 phpenc / jspenc）。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid grid-cols-3 gap-3">
            <div className="space-y-1.5">
              <Label>语言</Label>
              <Select value={lang} onValueChange={(v) => setLang(v as "php" | "jsp")}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="php">PHP（phpenc）</SelectItem>
                  <SelectItem value="jsp">JSP（jspenc）</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>建议文件名</Label>
              <Input
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                placeholder={lang === "jsp" ? "shell.jsp" : "shell.php"}
                className="font-mono text-xs"
              />
            </div>
            <div className="flex items-end pb-2">
              <div className="flex items-center gap-2">
                <Checkbox id="ws-gen-obfuscate" checked={obfuscate} onCheckedChange={(v) => setObfuscate(!!v)} />
                <Label htmlFor="ws-gen-obfuscate" className="font-normal text-sm">
                  轻度混淆
                </Label>
              </div>
            </div>
          </div>
          {result && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2">
                <div className="min-w-0">
                  <div className="text-[11px] text-muted-foreground">
                    密钥 key_b64 · {result.kind} · {result.filename}
                  </div>
                  <div className="truncate font-mono text-xs" title={result.key_b64}>
                    {result.key_b64}
                  </div>
                </div>
                <Button size="sm" variant="outline" onClick={() => void copy(result.key_b64, "密钥")}>
                  <CopyIcon className="size-3.5" /> 复制密钥
                </Button>
              </div>
              <Textarea readOnly rows={12} value={result.content} className="font-mono text-[11px]" />
              <div className="flex justify-end gap-2">
                <Button size="sm" variant="outline" onClick={() => void copy(result.content, "马内容")}>
                  <CopyIcon className="size-3.5" /> 复制内容
                </Button>
                <Button size="sm" variant="outline" onClick={download}>
                  <DownloadIcon className="size-3.5" /> 下载 {result.filename}
                </Button>
              </div>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
          <Button onClick={() => void generate()} disabled={busy}>
            {busy ? <Loader2Icon className="size-4 animate-spin" /> : null}
            {result ? "重新生成" : "生成"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
