"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Asset, Company, ManualAssetInput, NewAssetType } from "@/lib/types";

const TYPES: { value: NewAssetType; label: string }[] = [
  { value: "root_domain", label: "根域名" },
  { value: "ip", label: "IP" },
  { value: "subdomain", label: "子域名" },
  { value: "app", label: "应用" },
  { value: "service", label: "服务" },
  { value: "endpoint", label: "接口" },
];

const EMPTY_FORM = {
  companyId: "",
  domain: "",
  icp: "",
  recordType: "",
  recordValue: "",
  ip: "",
  appName: "",
  bundleId: "",
  category: "",
  description: "",
  appIcp: "",
  url: "",
  serviceType: "http",
  serviceName: "",
  port: "",
  pageTitle: "",
  statusCode: "",
  contentLength: "",
  technologies: "",
  faviconMmh3: "",
  method: "",
  os: "",
  country: "",
  city: "",
  asn: "",
  org: "",
  banner: "",
  note: "",
  tags: "",
  importance: "",
  assetStatus: "",
};

type FormState = typeof EMPTY_FORM;

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function optNumber(raw: string): number | null {
  const v = raw.trim();
  if (v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function AssetManualDrawer({
  open,
  onOpenChange,
  asset,
  defaultType,
  defaultCompanyId,
  companies,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  asset?: Asset | null;
  defaultType?: string;
  defaultCompanyId?: number;
  companies: Company[];
  onSaved: () => void;
}) {
  const editing = !!asset;
  const [type, setType] = React.useState<NewAssetType>("root_domain");
  const [form, setForm] = React.useState<FormState>(EMPTY_FORM);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    if (asset) {
      setType(asset.type);
      setForm({
        companyId: asset.company_id ? String(asset.company_id) : "",
        domain: asset.domain ?? "",
        icp: asset.icp ?? "",
        recordType: asset.record_type ?? "",
        recordValue: Array.isArray(asset.record_value) ? asset.record_value.join(", ") : (asset.record_value ?? ""),
        ip: asset.ip ?? "",
        appName: asset.app_name ?? "",
        bundleId: asset.bundle_id ?? "",
        category: asset.category ?? "",
        description: asset.app_description ?? "",
        appIcp: asset.app_icp ?? "",
        url: asset.url ?? "",
        serviceType: asset.service_type || (asset.url ? "http" : "other"),
        serviceName: asset.service_name ?? "",
        port: asset.port != null ? String(asset.port) : "",
        pageTitle: asset.page_title ?? "",
        statusCode: asset.status_code != null ? String(asset.status_code) : "",
        contentLength: asset.content_length != null ? String(asset.content_length) : "",
        technologies: (asset.technologies ?? []).join(", "),
        faviconMmh3: asset.favicon_mmh3 ?? "",
        method: asset.method ?? "",
        os: asset.os ?? "",
        country: asset.country ?? "",
        city: asset.city ?? "",
        asn: asset.asn ?? "",
        org: asset.org ?? "",
        banner: asset.banner ?? "",
        note: asset.note ?? "",
        tags: (asset.tags ?? []).join(", "),
        importance: asset.importance ?? "",
        assetStatus: asset.asset_status ?? "",
      });
    } else {
      const t = defaultType && defaultType !== "company" ? (defaultType as NewAssetType) : "root_domain";
      setType(t);
      setForm({
        ...EMPTY_FORM,
        companyId: defaultCompanyId ? String(defaultCompanyId) : "",
        serviceType: t === "service" ? "http" : "http",
      });
    }
  }, [open, asset, defaultType, defaultCompanyId]);

  const setField = (k: keyof FormState) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async () => {
    setBusy(true);
    try {
      const input: ManualAssetInput = {
        type,
        company_id: form.companyId.trim() === "" ? null : Number(form.companyId),
        os: form.os,
        country: form.country,
        city: form.city,
        asn: form.asn,
        org: form.org,
        banner: form.banner,
        domain: form.domain,
        icp: form.icp,
        record_type: form.recordType,
        record_value: splitList(form.recordValue),
        ip: form.ip,
        app_name: form.appName,
        bundle_id: form.bundleId,
        category: form.category,
        description: form.description,
        app_icp: form.appIcp,
        url: form.url,
        service_type: type === "service" ? form.serviceType : undefined,
        service_name: form.serviceName,
        port: form.port.trim() === "" ? 0 : Number(form.port),
        page_title: form.pageTitle,
        status_code: optNumber(form.statusCode),
        content_length: optNumber(form.contentLength),
        technologies: splitList(form.technologies),
        favicon_mmh3: form.faviconMmh3,
        method: form.method,
      };
      let saved: Asset;
      if (asset) {
        saved = await api.updateManualAsset(asset.id, input);
      } else {
        saved = await api.createManualAsset(input);
      }
      const hasAnnotation =
        form.note.trim() !== "" ||
        form.tags.trim() !== "" ||
        form.importance.trim() !== "" ||
        form.assetStatus.trim() !== "" ||
        editing;
      if (hasAnnotation) {
        await api.patchAssetAnnotation(saved.id, {
          note: form.note,
          tags: splitList(form.tags),
          importance: form.importance,
          asset_status: form.assetStatus,
        });
      }
      toast.success(editing ? "资产已更新" : "资产已新增");
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const isDomain = type === "root_domain" || type === "subdomain";
  const isHTTP = type === "service" && form.serviceType === "http";

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[560px]! sm:max-w-[560px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>{editing ? "编辑资产" : "新增资产"}</SheetTitle>
          <SheetDescription>
            {editing
              ? "可修改身份与结构化字段（资产类型不可修改）；空的可选字段会清空对应列。"
              : "手工登记资产走与引擎写入相同的归一化/归属管线（source_type=manual），自然键重复会提示已有资产编号。"}
          </SheetDescription>
        </SheetHeader>
        <div className="flex-1 overflow-y-auto p-6">
          <FieldGroup>
            <div className="grid grid-cols-2 gap-3">
              <Field>
                <FieldLabel htmlFor="am-type">资产类型</FieldLabel>
                <Select value={type} onValueChange={(v) => setType(v as NewAssetType)} disabled={editing}>
                  <SelectTrigger id="am-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {TYPES.map((t) => (
                        <SelectItem key={t.value} value={t.value}>
                          {t.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field>
                <FieldLabel htmlFor="am-company">所属企业</FieldLabel>
                <Select
                  value={form.companyId || "__auto__"}
                  onValueChange={(v) => setForm((f) => ({ ...f, companyId: v === "__auto__" ? "" : v }))}
                >
                  <SelectTrigger id="am-company">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="__auto__">
                        {editing ? "自动归属（重算）" : "自动归属（按企业范围）"}
                      </SelectItem>
                      {companies.map((c) => (
                        <SelectItem key={c.id} value={String(c.id)}>
                          {c.name}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {isDomain && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="am-domain">域名 *</FieldLabel>
                  <Input
                    id="am-domain"
                    placeholder="example.com / sub.example.com"
                    value={form.domain}
                    onChange={setField("domain")}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-icp">ICP 备案</FieldLabel>
                  <Input id="am-icp" value={form.icp} onChange={setField("icp")} />
                </Field>
                {type === "subdomain" && (
                  <>
                    <Field>
                      <FieldLabel htmlFor="am-record-type">解析类型</FieldLabel>
                      <Input
                        id="am-record-type"
                        placeholder="A / AAAA / CNAME / TXT"
                        value={form.recordType}
                        onChange={setField("recordType")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-record-value">解析值（逗号/换行分隔）</FieldLabel>
                      <Input id="am-record-value" value={form.recordValue} onChange={setField("recordValue")} />
                    </Field>
                  </>
                )}
              </div>
            )}

            {type === "ip" && (
              <Field>
                <FieldLabel htmlFor="am-ip">IP 地址 *</FieldLabel>
                <Input id="am-ip" placeholder="203.0.113.10" value={form.ip} onChange={setField("ip")} />
              </Field>
            )}

            {type === "app" && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="am-app-name">应用名称 *</FieldLabel>
                  <Input id="am-app-name" value={form.appName} onChange={setField("appName")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-bundle">Bundle ID</FieldLabel>
                  <Input id="am-bundle" value={form.bundleId} onChange={setField("bundleId")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-cat">分类</FieldLabel>
                  <Input id="am-cat" value={form.category} onChange={setField("category")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-app-icp">ICP 备案</FieldLabel>
                  <Input id="am-app-icp" value={form.appIcp} onChange={setField("appIcp")} />
                </Field>
                <Field className="col-span-2">
                  <FieldLabel htmlFor="am-app-desc">描述</FieldLabel>
                  <Textarea id="am-app-desc" rows={2} value={form.description} onChange={setField("description")} />
                </Field>
              </div>
            )}

            {type === "service" && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="am-svc-type">服务子类型</FieldLabel>
                  <Select
                    value={form.serviceType}
                    onValueChange={(v) => setForm((f) => ({ ...f, serviceType: v }))}
                    disabled={editing}
                  >
                    <SelectTrigger id="am-svc-type">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        <SelectItem value="http">HTTP(S)</SelectItem>
                        <SelectItem value="other">其他（TCP/UDP 端口服务）</SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
                {isHTTP ? (
                  <>
                    <Field>
                      <FieldLabel htmlFor="am-url">URL *</FieldLabel>
                      <Input
                        id="am-url"
                        placeholder="https://example.com"
                        value={form.url}
                        onChange={setField("url")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-svc-ip">IP</FieldLabel>
                      <Input id="am-svc-ip" value={form.ip} onChange={setField("ip")} />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-title">页面标题</FieldLabel>
                      <Input id="am-title" value={form.pageTitle} onChange={setField("pageTitle")} />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-status">状态码</FieldLabel>
                      <Input
                        id="am-status"
                        inputMode="numeric"
                        value={form.statusCode}
                        onChange={setField("statusCode")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-cl">响应长度</FieldLabel>
                      <Input
                        id="am-cl"
                        inputMode="numeric"
                        value={form.contentLength}
                        onChange={setField("contentLength")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-favicon">Favicon MMH3</FieldLabel>
                      <Input id="am-favicon" value={form.faviconMmh3} onChange={setField("faviconMmh3")} />
                    </Field>
                    <Field className="col-span-2">
                      <FieldLabel htmlFor="am-tech">技术指纹（逗号分隔）</FieldLabel>
                      <Input
                        id="am-tech"
                        placeholder="nginx, php"
                        value={form.technologies}
                        onChange={setField("technologies")}
                      />
                    </Field>
                  </>
                ) : (
                  <>
                    <Field>
                      <FieldLabel htmlFor="am-other-domain">域名</FieldLabel>
                      <Input
                        id="am-other-domain"
                        placeholder="example.com（与 IP 至少填一项）"
                        value={form.domain}
                        onChange={setField("domain")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-other-ip">IP</FieldLabel>
                      <Input id="am-other-ip" value={form.ip} onChange={setField("ip")} />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-port">端口 *</FieldLabel>
                      <Input
                        id="am-port"
                        inputMode="numeric"
                        placeholder="22"
                        value={form.port}
                        onChange={setField("port")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="am-svc-name">服务名 *</FieldLabel>
                      <Input
                        id="am-svc-name"
                        placeholder="ssh / mysql / redis"
                        value={form.serviceName}
                        onChange={setField("serviceName")}
                      />
                    </Field>
                  </>
                )}
              </div>
            )}

            {type === "endpoint" && (
              <div className="grid grid-cols-2 gap-3">
                <Field className="col-span-2">
                  <FieldLabel htmlFor="am-ep-url">完整地址 *</FieldLabel>
                  <Input
                    id="am-ep-url"
                    placeholder="https://example.com/api/users"
                    value={form.url}
                    onChange={setField("url")}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-ep-method">请求方法 *</FieldLabel>
                  <Input id="am-ep-method" placeholder="GET / POST" value={form.method} onChange={setField("method")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-ep-ip">IP</FieldLabel>
                  <Input id="am-ep-ip" value={form.ip} onChange={setField("ip")} />
                </Field>
              </div>
            )}

            <div className="border-t pt-4">
              <div className="mb-2 font-medium text-xs">增强信息（测绘字段）</div>
              <div className="grid grid-cols-3 gap-3">
                <Field>
                  <FieldLabel htmlFor="am-os">OS</FieldLabel>
                  <Input id="am-os" value={form.os} onChange={setField("os")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-country">国家</FieldLabel>
                  <Input id="am-country" value={form.country} onChange={setField("country")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-city">城市</FieldLabel>
                  <Input id="am-city" value={form.city} onChange={setField("city")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-asn">ASN</FieldLabel>
                  <Input id="am-asn" value={form.asn} onChange={setField("asn")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-org">组织</FieldLabel>
                  <Input id="am-org" value={form.org} onChange={setField("org")} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="am-banner">Banner</FieldLabel>
                  <Input id="am-banner" value={form.banner} onChange={setField("banner")} />
                </Field>
              </div>
            </div>

            <div className="border-t pt-4">
              <div className="mb-2 font-medium text-xs">人工标注</div>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="am-note">备注</FieldLabel>
                  <Textarea id="am-note" rows={2} value={form.note} onChange={setField("note")} />
                </Field>
                <div className="space-y-3">
                  <Field>
                    <FieldLabel htmlFor="am-tags">标签（逗号分隔）</FieldLabel>
                    <Input id="am-tags" placeholder="prod, edge" value={form.tags} onChange={setField("tags")} />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="am-importance">重要性</FieldLabel>
                    <Input
                      id="am-importance"
                      placeholder="low / medium / high"
                      value={form.importance}
                      onChange={setField("importance")}
                    />
                  </Field>
                </div>
              </div>
            </div>
          </FieldGroup>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={busy}>
            {busy ? "保存中…" : "保存"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
