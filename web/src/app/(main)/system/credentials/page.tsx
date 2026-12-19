"use client";

import * as React from "react";

import {
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  KeyRoundIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  Trash2Icon,
  Wand2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  CredentialCenterStats,
  CredentialDetail,
  CredentialReuseRow,
  CredentialTarget,
  CredentialTOTP,
  CredentialView,
} from "@/lib/types";

const PAGE_SIZE = 20;

const CRED_TYPES: { value: string; label: string }[] = [
  { value: "password", label: "密码" },
  { value: "hash", label: "Hash" },
  { value: "token", label: "Token" },
  { value: "key", label: "Key / 私钥" },
  { value: "cookie", label: "Cookie" },
  { value: "session", label: "Session" },
  { value: "totp", label: "TOTP" },
  { value: "oauth", label: "OAuth" },
  { value: "other", label: "其他" },
];

const CRED_STATUSES: { value: string; label: string }[] = [
  { value: "unknown", label: "未知" },
  { value: "valid", label: "有效" },
  { value: "invalid", label: "无效" },
  { value: "expired", label: "已过期" },
  { value: "locked", label: "已锁定" },
  { value: "disabled", label: "已禁用" },
];

const STATUS_FILTER_OPTIONS: { value: string; label: string }[] = [
  ...CRED_STATUSES,
  { value: "attention", label: "需关注（无效/过期/锁定）" },
];

const EXPIRY_OPTIONS: { value: string; label: string }[] = [
  { value: "any", label: "全部有效期" },
  { value: "attention", label: "即将过期/已过期" },
  { value: "expiring", label: "7 天内过期" },
  { value: "expired", label: "已过期" },
  { value: "valid", label: "有效期内" },
  { value: "none", label: "未设置有效期" },
];

const TARGET_STATUSES: { value: string; label: string }[] = [
  { value: "candidate", label: "候选" },
  { value: "unknown", label: "未知" },
  { value: "valid", label: "可登录" },
  { value: "invalid", label: "无效" },
  { value: "locked", label: "已锁定" },
  { value: "captcha", label: "验证码" },
  { value: "mfa_required", label: "需 MFA" },
  { value: "expired", label: "已过期" },
  { value: "blocked", label: "已封禁" },
];

const USAGE_RESULTS: { value: string; label: string }[] = [
  { value: "success", label: "成功" },
  { value: "failure", label: "失败" },
  { value: "locked", label: "账号锁定" },
  { value: "captcha", label: "触发验证码" },
  { value: "mfa_required", label: "需要 MFA" },
  { value: "expired", label: "已过期" },
  { value: "blocked", label: "已封禁" },
  { value: "unknown", label: "未知" },
];

const EMPTY_STATS: CredentialCenterStats = {
  total: 0,
  valid: 0,
  invalid: 0,
  unknown: 0,
  expired: 0,
  expiring_soon: 0,
  with_mfa: 0,
  with_captcha: 0,
  reuse_groups: 0,
  targets_total: 0,
  targets_valid: 0,
  targets_restricted: 0,
};

function credTypeLabel(t: string): string {
  return CRED_TYPES.find((o) => o.value === t)?.label ?? (t || "—");
}

function credStatusLabel(s: string): string {
  return CRED_STATUSES.find((o) => o.value === s)?.label ?? (s || "—");
}

function statusVariant(s: string): "default" | "secondary" | "outline" | "destructive" {
  switch (s) {
    case "valid":
      return "default";
    case "invalid":
    case "locked":
    case "expired":
      return "destructive";
    case "unknown":
    case "candidate":
      return "secondary";
    default:
      return "outline";
  }
}

function targetStatusLabel(s: string): string {
  return TARGET_STATUSES.find((o) => o.value === s)?.label ?? (s || "—");
}

function expiryLabel(state: string): string {
  switch (state) {
    case "expired":
      return "已过期";
    case "expiring":
      return "即将过期";
    case "valid":
      return "有效期内";
    default:
      return "无有效期";
  }
}

function expiryVariant(state: string): "default" | "secondary" | "outline" | "destructive" {
  if (state === "expired") return "destructive";
  if (state === "expiring") return "secondary";
  if (state === "valid") return "default";
  return "outline";
}

function fmtTime(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function fmtRemaining(seconds?: number): string {
  if (seconds === undefined || seconds === null) return "";
  if (seconds <= 0) return "已过期";
  const day = Math.floor(seconds / 86400);
  const hour = Math.floor((seconds % 86400) / 3600);
  const min = Math.floor((seconds % 3600) / 60);
  if (day > 0) return `${day} 天 ${hour} 小时`;
  if (hour > 0) return `${hour} 小时 ${min} 分`;
  return `${Math.max(1, min)} 分钟`;
}

function targetDisplayLabel(t: CredentialTarget): string {
  if (t.target_label) return t.target_label;
  if (t.asset_label) return t.asset_label;
  return `资产 #${t.asset_id}`;
}

function describeError(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

type CredFields = {
  credential_type: string;
  account: string;
  domain: string;
  target_asset_id: string;
  status: string;
  expires_at: string;
  lockout_threshold: string;
  cooldown_seconds: string;
  mfa_required: boolean;
  captcha_required: boolean;
  notes: string;
  source: string;
};

type CreateForm = CredFields & { secret_value: string };

const EMPTY_CREATE: CreateForm = {
  credential_type: "password",
  account: "",
  domain: "",
  secret_value: "",
  target_asset_id: "",
  status: "unknown",
  expires_at: "",
  lockout_threshold: "",
  cooldown_seconds: "",
  mfa_required: false,
  captcha_required: false,
  notes: "",
  source: "manual",
};

type EditForm = CredFields & { secret_value: string };

function editFormFromDetail(d: CredentialDetail): EditForm {
  const c = d.credential;
  return {
    credential_type: c.credential_type || "password",
    account: c.account || "",
    domain: c.domain || "",
    target_asset_id: c.target_asset_id > 0 ? String(c.target_asset_id) : "",
    status: c.status || "unknown",
    expires_at: c.expires_at ?? "",
    lockout_threshold: c.lockout_threshold > 0 ? String(c.lockout_threshold) : "",
    cooldown_seconds: c.cooldown_seconds > 0 ? String(c.cooldown_seconds) : "",
    mfa_required: c.mfa_required,
    captcha_required: c.captcha_required,
    notes: c.notes ?? "",
    source: c.source || "",
    secret_value: "",
  };
}

function parseExtraDraft(raw: string): Record<string, unknown> | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  try {
    const v = JSON.parse(trimmed);
    if (!v || typeof v !== "object" || Array.isArray(v)) return "invalid";
    return v as Record<string, unknown>;
  } catch {
    return "invalid";
  }
}

function CredentialFieldsForm(props: {
  idPrefix: string;
  form: CredFields;
  onChange: (patch: Partial<CredFields>) => void;
  secretSlot: React.ReactNode;
}) {
  const { idPrefix, form, onChange, secretSlot } = props;
  return (
    <div className="grid gap-3">
      <div className="grid grid-cols-3 gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-type`}>类型</Label>
          <Select value={form.credential_type} onValueChange={(v) => onChange({ credential_type: v })}>
            <SelectTrigger id={`${idPrefix}-type`}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {CRED_TYPES.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-status`}>状态</Label>
          <Select value={form.status} onValueChange={(v) => onChange({ status: v })}>
            <SelectTrigger id={`${idPrefix}-status`}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {CRED_STATUSES.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-asset`}>目标资产 ID（可选）</Label>
          <Input
            id={`${idPrefix}-asset`}
            value={form.target_asset_id}
            onChange={(e) => onChange({ target_asset_id: e.target.value })}
            inputMode="numeric"
          />
        </div>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-account`}>账号</Label>
          <Input
            id={`${idPrefix}-account`}
            value={form.account}
            onChange={(e) => onChange({ account: e.target.value })}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-domain`}>域名 / IP</Label>
          <Input id={`${idPrefix}-domain`} value={form.domain} onChange={(e) => onChange({ domain: e.target.value })} />
        </div>
      </div>
      {secretSlot}
      <div className="grid grid-cols-3 gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-expires`}>过期时间（可选）</Label>
          <Input
            id={`${idPrefix}-expires`}
            value={form.expires_at}
            onChange={(e) => onChange({ expires_at: e.target.value })}
            placeholder="2026-12-31 23:59:59"
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-lockout`}>锁定阈值（失败次数）</Label>
          <Input
            id={`${idPrefix}-lockout`}
            value={form.lockout_threshold}
            onChange={(e) => onChange({ lockout_threshold: e.target.value })}
            placeholder="默认 3"
            inputMode="numeric"
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${idPrefix}-cooldown`}>冷却秒数</Label>
          <Input
            id={`${idPrefix}-cooldown`}
            value={form.cooldown_seconds}
            onChange={(e) => onChange({ cooldown_seconds: e.target.value })}
            placeholder="默认 900"
            inputMode="numeric"
          />
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-1.5 text-xs" htmlFor={`${idPrefix}-mfa`}>
          <input
            id={`${idPrefix}-mfa`}
            type="checkbox"
            checked={form.mfa_required}
            onChange={(e) => onChange({ mfa_required: e.target.checked })}
          />
          需要 MFA/动态码
        </label>
        <label className="flex items-center gap-1.5 text-xs" htmlFor={`${idPrefix}-captcha`}>
          <input
            id={`${idPrefix}-captcha`}
            type="checkbox"
            checked={form.captcha_required}
            onChange={(e) => onChange({ captcha_required: e.target.checked })}
          />
          触发验证码
        </label>
        <div className="min-w-36 flex-1">
          <Label htmlFor={`${idPrefix}-source`} className="text-xs">
            来源
          </Label>
          <Input
            id={`${idPrefix}-source`}
            value={form.source}
            onChange={(e) => onChange({ source: e.target.value })}
            className="mt-1"
          />
        </div>
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor={`${idPrefix}-notes`}>备注</Label>
        <Input id={`${idPrefix}-notes`} value={form.notes} onChange={(e) => onChange({ notes: e.target.value })} />
      </div>
    </div>
  );
}

export default function CredentialsPage() {
  const [items, setItems] = React.useState<CredentialView[]>([]);
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<CredentialCenterStats>(EMPTY_STATS);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [view, setView] = React.useState("list");
  const [qDraft, setQDraft] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("all");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [expiryFilter, setExpiryFilter] = React.useState("any");
  const [page, setPage] = React.useState(1);
  const [matrix, setMatrix] = React.useState<CredentialReuseRow[]>([]);
  const [matrixLoading, setMatrixLoading] = React.useState(false);

  const [revealed, setRevealed] = React.useState<Record<number, string>>({});
  const [revealBusy, setRevealBusy] = React.useState<number | null>(null);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [createForm, setCreateForm] = React.useState<CreateForm>(EMPTY_CREATE);
  const [createExtra, setCreateExtra] = React.useState("");
  const [createBusy, setCreateBusy] = React.useState(false);

  const [detail, setDetail] = React.useState<CredentialDetail | null>(null);
  const [detailId, setDetailId] = React.useState<number | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [totp, setTotp] = React.useState<CredentialTOTP | null>(null);
  const [totpRemaining, setTotpRemaining] = React.useState(0);
  const [totpBusy, setTotpBusy] = React.useState(false);
  const [refreshTokenBusy, setRefreshTokenBusy] = React.useState(false);
  const [discoverBusy, setDiscoverBusy] = React.useState(false);
  const [targetBusy, setTargetBusy] = React.useState<number | null>(null);
  const [usageBusy, setUsageBusy] = React.useState(false);
  const [usageForm, setUsageForm] = React.useState({
    asset_id: "",
    use_method: "web_login",
    result: "success",
    notes: "",
  });
  const [editOpen, setEditOpen] = React.useState(false);
  const [editForm, setEditForm] = React.useState<EditForm | null>(null);
  const [editExtra, setEditExtra] = React.useState("");
  const [editBusy, setEditBusy] = React.useState(false);
  const [deleteBusy, setDeleteBusy] = React.useState(false);

  const filterParams = React.useMemo(
    () => ({
      q: query || undefined,
      type: typeFilter === "all" ? undefined : typeFilter,
      status: statusFilter === "all" ? undefined : statusFilter,
      expiry_state: expiryFilter === "any" ? undefined : expiryFilter,
    }),
    [query, typeFilter, statusFilter, expiryFilter],
  );

  const loadList = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.credentials({ ...filterParams, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE });
      setItems(res.items);
      setTotal(res.total);
      setStats(res.stats ?? EMPTY_STATS);
      setError("");
    } catch (e) {
      setError(`加载凭据失败：${describeError(e)}`);
    } finally {
      setLoading(false);
    }
  }, [filterParams, page]);

  const loadMatrix = React.useCallback(async () => {
    setMatrixLoading(true);
    try {
      const res = await api.credentialReuseMatrix(filterParams);
      setMatrix(res.items);
      setError("");
    } catch (e) {
      setError(`加载复用矩阵失败：${describeError(e)}`);
    } finally {
      setMatrixLoading(false);
    }
  }, [filterParams]);

  React.useEffect(() => {
    void loadList();
  }, [loadList]);

  React.useEffect(() => {
    if (view === "matrix") void loadMatrix();
  }, [view, loadMatrix]);

  React.useEffect(() => {
    if (!totp) return;
    setTotpRemaining(totp.remaining_seconds);
    const timer = window.setInterval(() => {
      setTotpRemaining((r) => (r > 0 ? r - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [totp]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const reveal = async (id: number): Promise<string | null> => {
    const cached = revealed[id];
    if (cached !== undefined) return cached;
    setRevealBusy(id);
    try {
      const r = await api.revealCredentialSecret(id);
      setRevealed((prev) => ({ ...prev, [id]: r.secret_value }));
      return r.secret_value;
    } catch (e) {
      toast.error(`获取明文失败：${describeError(e)}`);
      return null;
    } finally {
      setRevealBusy(null);
    }
  };

  const hideSecret = (id: number) => {
    setRevealed((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard?.writeText(value);
      toast.success("已复制");
    } catch {
      toast.error("复制失败，请手动选择文本");
    }
  };

  const copySecret = async (id: number) => {
    const value = await reveal(id);
    if (value !== null) void copyText(value);
  };

  const openDetail = async (id: number) => {
    setDetailId(id);
    setDetailLoading(true);
    setTotp(null);
    try {
      const d = await api.credentialDetail(id);
      setDetail(d);
      const firstTargetAsset = d.targets.find((t) => t.asset_id > 0)?.asset_id ?? d.credential.target_asset_id;
      setUsageForm((prev) => ({ ...prev, asset_id: firstTargetAsset > 0 ? String(firstTargetAsset) : "" }));
    } catch (e) {
      toast.error(`加载凭据详情失败：${describeError(e)}`);
      setDetailId(null);
    } finally {
      setDetailLoading(false);
    }
  };

  const reloadDetail = async (id: number) => {
    try {
      const d = await api.credentialDetail(id);
      setDetail(d);
    } catch (e) {
      toast.error(`刷新详情失败：${describeError(e)}`);
    }
  };

  const submitCreate = async () => {
    const extraObj = parseExtraDraft(createExtra);
    if (extraObj === "invalid") {
      toast.error("secret_extra 必须是 JSON 对象");
      return;
    }
    const body: Parameters<typeof api.createCredential>[0] = {
      credential_type: createForm.credential_type,
      account: createForm.account.trim(),
      domain: createForm.domain.trim(),
      status: createForm.status,
      source: createForm.source.trim(),
      notes: createForm.notes.trim(),
      mfa_required: createForm.mfa_required,
      captcha_required: createForm.captcha_required,
    };
    if (createForm.secret_value.trim() !== "") body.secret_value = createForm.secret_value;
    if (extraObj) body.secret_extra = extraObj;
    if (createForm.target_asset_id.trim() !== "") body.target_asset_id = Number(createForm.target_asset_id);
    if (createForm.expires_at.trim() !== "") body.expires_at = createForm.expires_at.trim();
    if (createForm.lockout_threshold.trim() !== "") body.lockout_threshold = Number(createForm.lockout_threshold);
    if (createForm.cooldown_seconds.trim() !== "") body.cooldown_seconds = Number(createForm.cooldown_seconds);
    setCreateBusy(true);
    try {
      await api.createCredential(body);
      toast.success("凭据已创建（密钥加密存 vault）");
      setCreateOpen(false);
      setCreateForm(EMPTY_CREATE);
      setCreateExtra("");
      void loadList();
      if (view === "matrix") void loadMatrix();
    } catch (e) {
      toast.error(`创建失败：${describeError(e)}`);
    } finally {
      setCreateBusy(false);
    }
  };

  const submitEdit = async () => {
    if (!detail || !editForm) return;
    const extraObj = parseExtraDraft(editExtra);
    if (extraObj === "invalid") {
      toast.error("secret_extra 必须是 JSON 对象");
      return;
    }
    const body: Parameters<typeof api.patchCredential>[1] = {
      credential_type: editForm.credential_type,
      account: editForm.account.trim(),
      domain: editForm.domain.trim(),
      status: editForm.status,
      expires_at: editForm.expires_at.trim(),
      mfa_required: editForm.mfa_required,
      captcha_required: editForm.captcha_required,
      notes: editForm.notes.trim(),
      source: editForm.source.trim(),
      target_asset_id: editForm.target_asset_id.trim() === "" ? 0 : Number(editForm.target_asset_id),
    };
    if (editForm.lockout_threshold.trim() !== "") body.lockout_threshold = Number(editForm.lockout_threshold);
    if (editForm.cooldown_seconds.trim() !== "") body.cooldown_seconds = Number(editForm.cooldown_seconds);
    if (editForm.secret_value !== "") body.secret_value = editForm.secret_value;
    if (extraObj) body.secret_extra = extraObj;
    setEditBusy(true);
    try {
      const d = await api.patchCredential(detail.credential.id, body);
      setDetail(d);
      setEditForm(editFormFromDetail(d));
      setEditExtra("");
      setEditOpen(false);
      if (editForm.secret_value !== "") hideSecret(detail.credential.id);
      toast.success("凭据已更新");
      void loadList();
    } catch (e) {
      toast.error(`更新失败：${describeError(e)}`);
    } finally {
      setEditBusy(false);
    }
  };

  const deleteCredential = async () => {
    if (!detail) return;
    const id = detail.credential.id;
    if (
      !window.confirm(
        `删除凭据 #${id}「${detail.credential.account || detail.credential.domain}」？\n将同时删除 vault 中的密文与目标关联（软删除台账保留）。`,
      )
    )
      return;
    setDeleteBusy(true);
    try {
      await api.deleteCredential(id);
      toast.success("凭据已删除");
      hideSecret(id);
      setDetail(null);
      setDetailId(null);
      void loadList();
    } catch (e) {
      toast.error(`删除失败：${describeError(e)}`);
    } finally {
      setDeleteBusy(false);
    }
  };

  const discoverTargets = async () => {
    if (!detail) return;
    setDiscoverBusy(true);
    try {
      const r = await api.discoverCredentialTargets(detail.credential.id);
      toast.success(`自动发现完成：新增 ${r.added} 个候选目标（仅匹配资产，不会自动登录）`);
      await reloadDetail(detail.credential.id);
    } catch (e) {
      toast.error(`自动发现失败：${describeError(e)}`);
    } finally {
      setDiscoverBusy(false);
    }
  };

  const patchTarget = async (targetId: number, body: Parameters<typeof api.patchCredentialTarget>[2]) => {
    if (!detail) return;
    setTargetBusy(targetId);
    try {
      await api.patchCredentialTarget(detail.credential.id, targetId, body);
      await reloadDetail(detail.credential.id);
    } catch (e) {
      toast.error(`更新目标失败：${describeError(e)}`);
    } finally {
      setTargetBusy(null);
    }
  };

  const submitUsage = async () => {
    if (!detail) return;
    const aid = usageForm.asset_id.trim();
    setUsageBusy(true);
    try {
      const r = await api.recordCredentialUsageCenter(detail.credential.id, {
        asset_id: aid === "" ? undefined : Number(aid),
        use_method: usageForm.use_method,
        result: usageForm.result,
        notes: usageForm.notes.trim(),
      });
      const totalAttempts = `尝试 ${r.result.attempts} 次，连续失败 ${r.result.failure_count} 次`;
      if (r.result.cooldown_until) {
        toast.warning(
          `已记录：目标状态 ${targetStatusLabel(r.result.target_status)}，冷却至 ${fmtTime(r.result.cooldown_until)}（${totalAttempts}）`,
        );
      } else {
        toast.success(`已记录：目标状态 ${targetStatusLabel(r.result.target_status)}（${totalAttempts}）`);
      }
      setUsageForm((prev) => ({ ...prev, notes: "" }));
      await reloadDetail(detail.credential.id);
      void loadList();
    } catch (e) {
      toast.error(`记录失败：${describeError(e)}`);
    } finally {
      setUsageBusy(false);
    }
  };

  const fetchTOTP = async () => {
    if (!detail) return;
    setTotpBusy(true);
    try {
      const code = await api.credentialTOTP(detail.credential.id);
      setTotp(code);
      setTotpRemaining(code.remaining_seconds);
    } catch (e) {
      toast.error(`获取动态码失败：${describeError(e)}`);
    } finally {
      setTotpBusy(false);
    }
  };

  const refreshToken = async () => {
    if (!detail) return;
    setRefreshTokenBusy(true);
    try {
      const r = await api.refreshCredentialToken(detail.credential.id);
      toast.success(`Token 已刷新${r.expires_at ? `，过期时间 ${fmtTime(r.expires_at)}` : ""}`);
      hideSecret(detail.credential.id);
      await reloadDetail(detail.credential.id);
      void loadList();
    } catch (e) {
      toast.error(`刷新 Token 失败：${describeError(e)}`);
    } finally {
      setRefreshTokenBusy(false);
    }
  };

  const clearFilters = () => {
    setQDraft("");
    setQuery("");
    setTypeFilter("all");
    setStatusFilter("all");
    setExpiryFilter("any");
    setPage(1);
  };

  const filterSummary = React.useMemo(() => {
    const parts: string[] = [];
    if (typeFilter !== "all") parts.push(credTypeLabel(typeFilter));
    if (statusFilter !== "all")
      parts.push(STATUS_FILTER_OPTIONS.find((o) => o.value === statusFilter)?.label ?? statusFilter);
    if (expiryFilter !== "any") parts.push(EXPIRY_OPTIONS.find((o) => o.value === expiryFilter)?.label ?? expiryFilter);
    if (query) parts.push(`“${query}”`);
    return parts.join(" · ");
  }, [typeFilter, statusFilter, expiryFilter, query]);

  const renderSecretCell = (c: CredentialView) => {
    const shown = revealed[c.id];
    const isShown = shown !== undefined;
    return (
      <div className="flex items-center gap-1">
        <span className="min-w-0 flex-1 truncate font-mono text-xs" title={isShown ? shown : undefined}>
          {isShown ? shown || "—" : c.secret_hint || (c.secret_set ? "****" : "—")}
        </span>
        {c.secret_set && (
          <>
            <Button
              variant="ghost"
              size="icon-sm"
              title={isShown ? "隐藏密钥" : "显示明文密钥（写审计）"}
              disabled={revealBusy === c.id}
              onClick={(e) => {
                e.stopPropagation();
                if (isShown) hideSecret(c.id);
                else void reveal(c.id);
              }}
            >
              {isShown ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              title="复制明文密钥"
              onClick={(e) => {
                e.stopPropagation();
                void copySecret(c.id);
              }}
            >
              <CopyIcon className="size-3.5" />
            </Button>
          </>
        )}
      </div>
    );
  };

  const detailCred = detail?.credential ?? null;

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4">
      <header className="flex flex-wrap items-center gap-2">
        <div>
          <h1 className="text-lg font-semibold">凭据中心</h1>
          <p className="text-muted-foreground text-xs">
            管理可复用凭据：账号→主机/服务、来源、有效期与验证、使用记录、复用矩阵与 MFA/锁定策略；密钥加密存 vault
          </p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <Button
            size="sm"
            onClick={() => {
              setCreateForm(EMPTY_CREATE);
              setCreateExtra("");
              setCreateOpen(true);
            }}
          >
            <PlusIcon className="size-3.5" /> 新增凭据
          </Button>
          <Button
            variant="outline"
            size="icon"
            title="刷新"
            onClick={() => {
              void loadList();
              if (view === "matrix") void loadMatrix();
            }}
          >
            <RefreshCwIcon className={loading || matrixLoading ? "size-4 animate-spin" : "size-4"} />
          </Button>
        </div>
      </header>

      <p className="flex items-start gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
        <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
        密钥与 TOTP/refresh_token 等敏感字段加密存于
        vault，列表与详情只显示掩码；点击「显示/复制」会调用揭示接口并写访问审计。
        自动发现目标只匹配资产生成候选，不会自动登录；记录失败/锁定/验证码结果会触发冷却，避免高频重试导致封禁。
      </p>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <button
          type="button"
          className="bg-card rounded-lg border px-3 py-2 text-left hover:border-primary/40"
          onClick={() => {
            setView("list");
            setTypeFilter("all");
            setStatusFilter("all");
            setExpiryFilter("any");
            setPage(1);
          }}
        >
          <p className="text-muted-foreground text-[11px]">凭据总数</p>
          <p className="text-xl font-semibold tabular-nums">{stats.total}</p>
          <p className="text-muted-foreground text-[11px]">
            未知 {stats.unknown} · 无效 {stats.invalid}
          </p>
        </button>
        <button
          type="button"
          className="bg-card rounded-lg border px-3 py-2 text-left hover:border-primary/40"
          onClick={() => {
            setView("list");
            setStatusFilter("valid");
            setPage(1);
          }}
        >
          <p className="text-muted-foreground text-[11px]">有效凭据</p>
          <p className="text-xl font-semibold text-emerald-600 tabular-nums dark:text-emerald-400">{stats.valid}</p>
          <p className="text-muted-foreground text-[11px]">已验证可复用</p>
        </button>
        <button
          type="button"
          className="bg-card rounded-lg border px-3 py-2 text-left hover:border-primary/40"
          onClick={() => {
            setView("list");
            setExpiryFilter("attention");
            setPage(1);
          }}
        >
          <p className="text-muted-foreground text-[11px]">到期预警</p>
          <p className="text-xl font-semibold text-amber-600 tabular-nums dark:text-amber-400">
            {stats.expiring_soon}
            <span className="text-muted-foreground ml-1 text-xs font-normal">即将过期</span>
          </p>
          <p className="text-[11px] text-red-500">已过期 {stats.expired}</p>
        </button>
        <button
          type="button"
          className="bg-card rounded-lg border px-3 py-2 text-left hover:border-primary/40"
          onClick={() => setView("matrix")}
        >
          <p className="text-muted-foreground text-[11px]">复用组 / 目标资产</p>
          <p className="text-xl font-semibold text-sky-600 tabular-nums dark:text-sky-400">{stats.reuse_groups}</p>
          <p className="text-muted-foreground text-[11px]">
            目标 {stats.targets_total} · 可登录 {stats.targets_valid}
          </p>
        </button>
        <div className="bg-card rounded-lg border px-3 py-2">
          <p className="text-muted-foreground text-[11px]">风控限制</p>
          <p className="text-xl font-semibold text-orange-600 tabular-nums dark:text-orange-400">
            {stats.targets_restricted}
          </p>
          <p className="text-muted-foreground text-[11px]">
            MFA {stats.with_mfa} · 验证码 {stats.with_captcha}
          </p>
        </div>
      </div>

      <Tabs value={view} onValueChange={setView}>
        <TabsList>
          <TabsTrigger value="list">凭据列表 {total}</TabsTrigger>
          <TabsTrigger value="matrix">复用矩阵 {matrix.length || stats.reuse_groups}</TabsTrigger>
        </TabsList>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setQuery(qDraft.trim());
            }}
          >
            <Input
              value={qDraft}
              onChange={(e) => setQDraft(e.target.value)}
              placeholder="账号 / 域名 / 备注 / 来源（回车搜索）"
              className="w-64"
            />
            <Button type="submit" variant="outline" size="sm">
              搜索
            </Button>
          </form>
          <div className="w-36">
            <Select
              value={typeFilter}
              onValueChange={(v) => {
                setTypeFilter(v);
                setPage(1);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="全部类型" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部类型</SelectItem>
                {CRED_TYPES.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="w-44">
            <Select
              value={statusFilter}
              onValueChange={(v) => {
                setStatusFilter(v);
                setPage(1);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="全部状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                {STATUS_FILTER_OPTIONS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="w-44">
            <Select
              value={expiryFilter}
              onValueChange={(v) => {
                setExpiryFilter(v);
                setPage(1);
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {EXPIRY_OPTIONS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {filterSummary && (
            <Button variant="ghost" size="sm" onClick={clearFilters} className="text-muted-foreground text-xs">
              清除筛选（{filterSummary}）
            </Button>
          )}
        </div>

        {error && <p className="mt-2 rounded-lg bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}

        <TabsContent value="list" className="mt-3">
          <Card className="py-0">
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-20">类型</TableHead>
                    <TableHead>账号</TableHead>
                    <TableHead>域名 / 目标</TableHead>
                    <TableHead>凭据（掩码）</TableHead>
                    <TableHead className="w-28">状态</TableHead>
                    <TableHead className="w-32">有效期</TableHead>
                    <TableHead className="w-28">目标 / 复用</TableHead>
                    <TableHead className="w-28">最近验证</TableHead>
                    <TableHead className="w-16 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading && items.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={9} className="text-muted-foreground py-8 text-center text-sm">
                        加载中…
                      </TableCell>
                    </TableRow>
                  )}
                  {!loading && items.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={9} className="text-muted-foreground py-10 text-center text-sm">
                        暂无凭据。AI 通过 record_asset_credential / record_asset_intel(credential)
                        登记的凭据会自动进入这里；也可以手动新增。
                      </TableCell>
                    </TableRow>
                  )}
                  {items.map((c) => (
                    <TableRow
                      key={c.id}
                      className="cursor-pointer"
                      onClick={() => {
                        void openDetail(c.id);
                      }}
                    >
                      <TableCell>
                        <Badge variant="outline">{credTypeLabel(c.credential_type)}</Badge>
                      </TableCell>
                      <TableCell className="max-w-36">
                        <span className="block truncate font-mono text-xs" title={c.account}>
                          {c.account || "—"}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-44">
                        <span className="block truncate font-mono text-xs" title={c.domain}>
                          {c.domain || (c.target_asset_id ? `资产 #${c.target_asset_id}` : "—")}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-52" onClick={(e) => e.stopPropagation()}>
                        {renderSecretCell(c)}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge variant={statusVariant(c.status)}>{credStatusLabel(c.status)}</Badge>
                          {c.mfa_required && (
                            <Badge variant="outline" className="text-[10px]">
                              MFA
                            </Badge>
                          )}
                          {c.captcha_required && (
                            <Badge variant="outline" className="text-[10px]">
                              验证码
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        <Badge variant={expiryVariant(c.expiry_state)}>{expiryLabel(c.expiry_state)}</Badge>
                        {c.expires_at && (
                          <div className="text-muted-foreground mt-0.5 text-[11px]" title={c.expires_at}>
                            {fmtTime(c.expires_at)}
                            {c.expires_in_seconds !== undefined ? ` · ${fmtRemaining(c.expires_in_seconds)}` : ""}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="text-xs">
                        <div>
                          可登录 {c.valid_target_count} / 目标 {c.target_count}
                        </div>
                        {c.success_count > 0 && (
                          <div className="text-[11px] text-emerald-600 dark:text-emerald-400">
                            成功 {c.success_count} 次
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">
                        {c.last_verified_at ? fmtTime(c.last_verified_at) : "—"}
                      </TableCell>
                      <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            void openDetail(c.id);
                          }}
                        >
                          详情
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
          <div className="mt-2 flex items-center justify-between text-xs">
            <span className="text-muted-foreground">
              共 {total} 条 · 第 {page} / {totalPages} 页
            </span>
            <div className="flex gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                上一页
              </Button>
              <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                下一页
              </Button>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="matrix" className="mt-3">
          <Card className="py-0">
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>凭据</TableHead>
                    <TableHead className="w-24">状态</TableHead>
                    <TableHead className="w-36">目标 / 复用</TableHead>
                    <TableHead>目标明细（账号 → 主机/服务）</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {matrixLoading && matrix.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={4} className="text-muted-foreground py-8 text-center text-sm">
                        加载中…
                      </TableCell>
                    </TableRow>
                  )}
                  {!matrixLoading && matrix.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={4} className="text-muted-foreground py-10 text-center text-sm">
                        暂无复用矩阵数据。在凭据详情点击「自动发现目标」或记录使用结果后，这里会汇总凭据在各资产上的候选/可登录/锁定状态。
                      </TableCell>
                    </TableRow>
                  )}
                  {matrix.map((row) => (
                    <TableRow
                      key={row.credential.id}
                      className="cursor-pointer align-top"
                      onClick={() => {
                        void openDetail(row.credential.id);
                      }}
                    >
                      <TableCell>
                        <div className="font-mono text-xs">{row.credential.account || "—"}</div>
                        <div className="text-muted-foreground font-mono text-[11px]">
                          {row.credential.domain || "—"}
                        </div>
                        <Badge variant="outline" className="mt-1">
                          {credTypeLabel(row.credential.credential_type)}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={statusVariant(row.credential.status)}>
                          {credStatusLabel(row.credential.status)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div>
                          目标 {row.targets.length} · 可登录 {row.credential.valid_target_count}
                        </div>
                        {row.has_reuse && (
                          <Badge variant="secondary" className="mt-1">
                            多目标复用
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        {row.targets.length === 0 ? (
                          <span className="text-muted-foreground text-xs">暂无候选目标</span>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            {row.targets.map((t) => (
                              <Badge
                                key={t.id}
                                variant={statusVariant(t.status)}
                                title={t.target_domain || t.asset_domain}
                              >
                                {targetDisplayLabel(t)} · {targetStatusLabel(t.status)}
                                {t.mfa_required ? " · MFA" : ""}
                                {t.captcha_required ? " · 验证码" : ""}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* 详情抽屉 */}
      <Sheet
        open={detailId !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDetailId(null);
            setDetail(null);
            setTotp(null);
          }
        }}
      >
        <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-2xl">
          {detailLoading && !detail && (
            <div className="text-muted-foreground flex items-center gap-2 p-6 text-sm">
              <Loader2Icon className="size-4 animate-spin" /> 加载详情…
            </div>
          )}
          {detail && detailCred && (
            <>
              <SheetHeader>
                <SheetTitle className="flex flex-wrap items-center gap-2 pr-8">
                  <KeyRoundIcon className="size-4" />
                  <span className="font-mono break-all">{detailCred.account || "（无账号）"}</span>
                  {detailCred.domain && (
                    <span className="text-muted-foreground font-mono text-xs">@{detailCred.domain}</span>
                  )}
                  <Badge variant={statusVariant(detailCred.status)}>{credStatusLabel(detailCred.status)}</Badge>
                  <Badge variant="outline">{credTypeLabel(detailCred.credential_type)}</Badge>
                </SheetTitle>
                <SheetDescription>
                  #{detailCred.id} · 来源 {detailCred.source || "—"} · 首次任务{" "}
                  {detailCred.first_task_id > 0 ? `#${detailCred.first_task_id}` : "—"} · 最近更新{" "}
                  {fmtTime(detailCred.updated_at)}
                </SheetDescription>
              </SheetHeader>
              <div className="grid gap-4 px-4 pb-6 text-sm">
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      if (detailCred.id) setEditForm(editFormFromDetail(detail));
                      setEditExtra("");
                      setEditOpen(true);
                    }}
                  >
                    <PencilIcon className="size-3.5" /> 编辑
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      void openDetail(detailCred.id);
                    }}
                  >
                    <RefreshCwIcon className="size-3.5" /> 刷新详情
                  </Button>
                  <Button variant="destructive" size="sm" onClick={() => void deleteCredential()} disabled={deleteBusy}>
                    {deleteBusy ? (
                      <Loader2Icon className="size-3.5 animate-spin" />
                    ) : (
                      <Trash2Icon className="size-3.5" />
                    )}{" "}
                    删除
                  </Button>
                </div>

                {/* 密钥区 */}
                <div className="rounded-lg border p-3">
                  <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-medium">密钥</span>
                    <Badge variant={detailCred.vault_backed ? "default" : "secondary"}>
                      {detailCred.vault_backed ? "vault 加密" : "历史明文"}
                    </Badge>
                    <span className="text-muted-foreground">
                      {detailCred.secret_set ? "已保存" : "未保存明文"}
                      {detailCred.last_rotated_at ? ` · 最近轮换 ${fmtTime(detailCred.last_rotated_at)}` : ""}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="bg-muted min-w-0 flex-1 rounded px-2 py-1 font-mono text-xs break-all">
                      {revealed[detailCred.id] ?? detailCred.secret_hint ?? "—"}
                    </code>
                    {detailCred.secret_set && (
                      <>
                        {revealed[detailCred.id] === undefined ? (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={revealBusy === detailCred.id}
                            onClick={() => void reveal(detailCred.id)}
                          >
                            {revealBusy === detailCred.id ? (
                              <Loader2Icon className="size-3.5 animate-spin" />
                            ) : (
                              <EyeIcon className="size-3.5" />
                            )}
                            显示（写审计）
                          </Button>
                        ) : (
                          <Button size="sm" variant="outline" onClick={() => hideSecret(detailCred.id)}>
                            <EyeOffIcon className="size-3.5" /> 隐藏
                          </Button>
                        )}
                        <Button size="sm" variant="outline" onClick={() => void copySecret(detailCred.id)}>
                          <CopyIcon className="size-3.5" /> 复制
                        </Button>
                      </>
                    )}
                  </div>
                  {detailCred.totp_configured && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                      <Button size="sm" variant="outline" onClick={() => void fetchTOTP()} disabled={totpBusy}>
                        {totpBusy ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <Wand2Icon className="size-3.5" />
                        )}
                        生成 TOTP 动态码
                      </Button>
                      {totp && (
                        <>
                          <code className="bg-muted rounded px-2 py-1 font-mono text-base tracking-widest">
                            {totp.code}
                          </code>
                          <span className="text-muted-foreground">
                            剩余 {totpRemaining}s / {totp.period}s{totp.issuer ? ` · ${totp.issuer}` : ""}
                          </span>
                          <Button size="sm" variant="ghost" onClick={() => void copyText(totp.code)}>
                            <CopyIcon className="size-3.5" />
                          </Button>
                        </>
                      )}
                    </div>
                  )}
                  {detailCred.refresh_configured && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void refreshToken()}
                        disabled={refreshTokenBusy}
                      >
                        {refreshTokenBusy ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <RefreshCwIcon className="size-3.5" />
                        )}
                        刷新 OAuth Token
                      </Button>
                      <span className="text-muted-foreground">
                        使用 vault 中的 refresh_token + token_url 刷新并写回新令牌
                      </span>
                    </div>
                  )}
                </div>

                <dl className="grid grid-cols-[6.5rem_1fr] gap-y-1.5 text-xs">
                  <dt className="text-muted-foreground">有效期</dt>
                  <dd>
                    <Badge variant={expiryVariant(detailCred.expiry_state)}>
                      {expiryLabel(detailCred.expiry_state)}
                    </Badge>{" "}
                    {detailCred.expires_at ? fmtTime(detailCred.expires_at) : "—"}
                    {detailCred.expires_in_seconds !== undefined
                      ? `（${fmtRemaining(detailCred.expires_in_seconds)}）`
                      : ""}
                  </dd>
                  <dt className="text-muted-foreground">风控策略</dt>
                  <dd>
                    锁定阈值 {detailCred.lockout_threshold > 0 ? detailCred.lockout_threshold : 3} 次 · 冷却{" "}
                    {detailCred.cooldown_seconds > 0 ? detailCred.cooldown_seconds : 900}s
                    {detailCred.mfa_required ? " · 需要 MFA" : ""}
                    {detailCred.captcha_required ? " · 触发验证码" : ""}
                  </dd>
                  <dt className="text-muted-foreground">目标资产</dt>
                  <dd>{detailCred.target_asset_id ? `#${detailCred.target_asset_id}` : "—"}</dd>
                  <dt className="text-muted-foreground">使用统计</dt>
                  <dd>
                    共 {detailCred.usage_count} 次 · 成功 {detailCred.success_count} · 失败 {detailCred.failure_count}
                    {detailCred.last_used_at ? ` · 最近 ${fmtTime(detailCred.last_used_at)}` : ""}
                  </dd>
                  <dt className="text-muted-foreground">最近验证</dt>
                  <dd>{detailCred.last_verified_at ? fmtTime(detailCred.last_verified_at) : "—"}</dd>
                  <dt className="text-muted-foreground">备注</dt>
                  <dd className="break-all">{detailCred.notes || "—"}</dd>
                </dl>

                {/* 目标与复用矩阵 */}
                <div>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-xs">目标与复用（{detail.targets.length}）</span>
                    <Button size="sm" variant="outline" onClick={() => void discoverTargets()} disabled={discoverBusy}>
                      {discoverBusy ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <Wand2Icon className="size-3.5" />
                      )}
                      自动发现目标（不自动登录）
                    </Button>
                  </div>
                  {detail.targets.length === 0 ? (
                    <p className="text-muted-foreground rounded-md border border-dashed p-3 text-xs">
                      暂无候选目标。点击「自动发现目标」按凭据域名/公司匹配资产生成候选，或记录一次使用结果自动建档。
                    </p>
                  ) : (
                    <div className="grid gap-2">
                      {detail.targets.map((t: CredentialTarget) => (
                        <div key={t.id} className="rounded-md border p-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant={statusVariant(t.status)}>{targetStatusLabel(t.status)}</Badge>
                            <span className="font-mono">{targetDisplayLabel(t)}</span>
                            {t.target_domain && (
                              <span className="text-muted-foreground font-mono">({t.target_domain})</span>
                            )}
                            <span className="text-muted-foreground">
                              尝试 {t.attempts} · 失败 {t.failure_count}
                            </span>
                            {t.in_cooldown && (
                              <Badge variant="destructive">
                                冷却中 {t.cooldown_remaining_seconds ? `${t.cooldown_remaining_seconds}s` : ""}
                              </Badge>
                            )}
                            {t.mfa_required && <Badge variant="outline">MFA</Badge>}
                            {t.captcha_required && <Badge variant="outline">验证码</Badge>}
                          </div>
                          <div className="text-muted-foreground mt-1 flex flex-wrap gap-x-3">
                            <span>来源 {t.source || "—"}</span>
                            <span>方式 {t.method || "—"}</span>
                            {t.last_result && <span>最近结果 {t.last_result}</span>}
                            {t.last_attempt_at && <span>最近尝试 {fmtTime(t.last_attempt_at)}</span>}
                            {t.cooldown_until && <span>冷却至 {fmtTime(t.cooldown_until)}</span>}
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-2">
                            <div className="w-32">
                              <Select
                                value={t.status}
                                onValueChange={(v) => void patchTarget(t.id, { status: v })}
                                disabled={targetBusy === t.id}
                              >
                                <SelectTrigger size="sm">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  {TARGET_STATUSES.map((o) => (
                                    <SelectItem key={o.value} value={o.value}>
                                      {o.label}
                                    </SelectItem>
                                  ))}
                                </SelectContent>
                              </Select>
                            </div>
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={targetBusy === t.id}
                              onClick={() => void patchTarget(t.id, { clear_cooldown: true })}
                            >
                              清除冷却 / 解锁
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                  {detail.reuse_peers && detail.reuse_peers.length > 0 && (
                    <p className="text-muted-foreground mt-2 text-xs">
                      同密钥其它凭据：
                      {detail.reuse_peers
                        .map((p) => `#${p.id} ${p.account || "—"}@${p.domain || "—"} (${p.status})`)
                        .join("；")}
                    </p>
                  )}
                </div>

                {/* 记录使用结果 */}
                <div className="rounded-lg border p-3">
                  <div className="mb-2 text-xs font-medium">记录使用结果</div>
                  <div className="grid gap-2 sm:grid-cols-4">
                    <div className="grid gap-1">
                      <Label htmlFor="usage-asset" className="text-[11px]">
                        目标资产 ID
                      </Label>
                      <Input
                        id="usage-asset"
                        value={usageForm.asset_id}
                        onChange={(e) => setUsageForm((p) => ({ ...p, asset_id: e.target.value }))}
                        inputMode="numeric"
                        className="h-8"
                      />
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="usage-method" className="text-[11px]">
                        使用方式
                      </Label>
                      <Input
                        id="usage-method"
                        value={usageForm.use_method}
                        onChange={(e) => setUsageForm((p) => ({ ...p, use_method: e.target.value }))}
                        className="h-8"
                      />
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="usage-result" className="text-[11px]">
                        结果
                      </Label>
                      <Select
                        value={usageForm.result}
                        onValueChange={(v) => setUsageForm((p) => ({ ...p, result: v }))}
                      >
                        <SelectTrigger id="usage-result" size="sm">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {USAGE_RESULTS.map((o) => (
                            <SelectItem key={o.value} value={o.value}>
                              {o.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="usage-notes" className="text-[11px]">
                        备注
                      </Label>
                      <Input
                        id="usage-notes"
                        value={usageForm.notes}
                        onChange={(e) => setUsageForm((p) => ({ ...p, notes: e.target.value }))}
                        className="h-8"
                      />
                    </div>
                  </div>
                  <div className="mt-2">
                    <Button size="sm" onClick={() => void submitUsage()} disabled={usageBusy}>
                      {usageBusy ? <Loader2Icon className="size-3.5 animate-spin" /> : null} 提交使用结果
                    </Button>
                    <span className="text-muted-foreground ml-2 text-[11px]">
                      锁定/验证码/封禁会触发冷却并拒绝冷却期内重试
                    </span>
                  </div>
                </div>

                {/* 使用历史 */}
                <div>
                  <div className="mb-2 text-xs font-medium">使用记录（{detail.usages.length}）</div>
                  {detail.usages.length === 0 ? (
                    <p className="text-muted-foreground text-xs">暂无使用记录</p>
                  ) : (
                    <div className="max-h-64 overflow-auto rounded-md border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="text-[11px]">时间</TableHead>
                            <TableHead className="text-[11px]">结果</TableHead>
                            <TableHead className="text-[11px]">方式</TableHead>
                            <TableHead className="text-[11px]">资产</TableHead>
                            <TableHead className="text-[11px]">备注</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {detail.usages.map((u) => (
                            <TableRow key={u.id}>
                              <TableCell className="text-[11px]">{fmtTime(u.used_at)}</TableCell>
                              <TableCell className="text-[11px]">{u.result}</TableCell>
                              <TableCell className="text-[11px]">{u.use_method}</TableCell>
                              <TableCell className="text-[11px]">
                                {u.asset_id ? `#${u.asset_id}` : "—"}
                                {u.service_asset_id ? ` / 服务 #${u.service_asset_id}` : ""}
                              </TableCell>
                              <TableCell className="text-[11px]">{u.notes || "—"}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* 新建凭据 */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>新增凭据</DialogTitle>
            <DialogDescription>
              secret_value 与 secret_extra 中的 totp_secret / refresh_token / client_secret 会加密存入
              vault，接口与列表只返回掩码。
            </DialogDescription>
          </DialogHeader>
          <CredentialFieldsForm
            idPrefix="create"
            form={createForm}
            onChange={(patch) => setCreateForm((prev) => ({ ...prev, ...patch }))}
            secretSlot={
              <div className="grid gap-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="create-secret">密钥（secret_value）</Label>
                  <Input
                    id="create-secret"
                    type="password"
                    autoComplete="new-password"
                    value={createForm.secret_value}
                    onChange={(e) => setCreateForm((prev) => ({ ...prev, secret_value: e.target.value }))}
                    placeholder="密码 / Token / Hash / Cookie 等（加密存 vault）"
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="create-extra">附加字段 secret_extra（JSON 对象，可选）</Label>
                  <Textarea
                    id="create-extra"
                    value={createExtra}
                    onChange={(e) => setCreateExtra(e.target.value)}
                    placeholder='{"totp_secret":"...","token_url":"https://...","refresh_token":"...","client_id":"...","client_secret":"..."}'
                    className="min-h-20 font-mono text-xs"
                  />
                </div>
              </div>
            }
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void submitCreate()} disabled={createBusy}>
              {createBusy ? <Loader2Icon className="size-4 animate-spin" /> : null} 保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 编辑凭据 */}
      <Dialog open={editOpen} onOpenChange={setEditOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>编辑凭据 #{detailCred?.id}</DialogTitle>
            <DialogDescription>
              密钥/附加字段留空表示保持不变；填写新密钥会轮换 vault 中的密文并更新 last_rotated_at。
            </DialogDescription>
          </DialogHeader>
          {editForm && (
            <CredentialFieldsForm
              idPrefix="edit"
              form={editForm}
              onChange={(patch) => setEditForm((prev) => (prev ? { ...prev, ...patch } : prev))}
              secretSlot={
                <div className="grid gap-3">
                  <div className="grid gap-1.5">
                    <Label htmlFor="edit-secret">轮换密钥（secret_value，留空不变）</Label>
                    <Input
                      id="edit-secret"
                      type="password"
                      autoComplete="new-password"
                      value={editForm.secret_value}
                      onChange={(e) => setEditForm((prev) => (prev ? { ...prev, secret_value: e.target.value } : prev))}
                      placeholder="填写新密钥以轮换"
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="edit-extra">替换附加字段 secret_extra（JSON，留空不变）</Label>
                    <Textarea
                      id="edit-extra"
                      value={editExtra}
                      onChange={(e) => setEditExtra(e.target.value)}
                      placeholder={
                        detailCred?.totp_configured || detailCred?.refresh_configured
                          ? "已配置 TOTP/刷新令牌（内容不回显）。如需修改请填写完整 JSON（含 totp_secret / refresh_token 等）。"
                          : '例如 {"label":"web","token_url":"https://..."}'
                      }
                      className="min-h-16 font-mono text-xs"
                    />
                  </div>
                </div>
              }
            />
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void submitEdit()} disabled={editBusy}>
              {editBusy ? <Loader2Icon className="size-4 animate-spin" /> : null} 保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
