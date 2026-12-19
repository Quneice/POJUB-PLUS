"use client";

import * as React from "react";

import { Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Company, CompanyRelation } from "@/lib/types";

const REL_TYPES = [
  { value: "subsidiary", label: "控股子公司" },
  { value: "branch", label: "分公司" },
  { value: "group", label: "集团隶属" },
  { value: "equity", label: "参股" },
  { value: "affiliate", label: "关联/同一控制人" },
  { value: "other", label: "其他" },
];

export function CompanyOrgDrawer({
  open,
  onOpenChange,
  company,
  companies,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  company: Company | null;
  companies: Company[];
  onSaved: () => void;
}) {
  const [orgType, setOrgType] = React.useState("");
  const [industry, setIndustry] = React.useState("");
  const [website, setWebsite] = React.useState("");
  const [address, setAddress] = React.useState("");
  const [importance, setImportance] = React.useState("3");
  const [aliases, setAliases] = React.useState("");
  const [description, setDescription] = React.useState("");

  const [relations, setRelations] = React.useState<CompanyRelation[]>([]);
  const [direction, setDirection] = React.useState<"parent" | "child">("parent");
  const [otherId, setOtherId] = React.useState("");
  const [relType, setRelType] = React.useState("subsidiary");
  const [pct, setPct] = React.useState("");
  const [source, setSource] = React.useState("");
  const [evidence, setEvidence] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const loadRelations = React.useCallback(async (companyId: number) => {
    try {
      setRelations(await api.companyRelations(companyId));
    } catch {
      setRelations([]);
    }
  }, []);

  React.useEffect(() => {
    if (!open || !company) return;
    setOrgType(company.org_type ?? "");
    setIndustry(company.industry ?? "");
    setWebsite(company.website ?? "");
    setAddress(company.address ?? "");
    setImportance(String(company.importance ?? 3));
    setAliases((company.aliases ?? []).join(", "));
    setDescription(company.description ?? "");
    setOtherId("");
    setPct("");
    setSource("");
    setEvidence("");
    setNotes("");
    void loadRelations(company.id);
  }, [open, company, loadRelations]);

  if (!company) return null;
  const others = companies.filter((c) => c.id !== company.id);

  const saveProfile = async () => {
    setBusy(true);
    try {
      await api.updateCompanyProfile(company.id, {
        org_type: orgType,
        industry,
        website,
        address,
        importance: Number(importance),
        aliases: aliases
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        description,
      });
      toast.success("企业档案已保存");
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const addRelation = async () => {
    if (!otherId) {
      toast.error("请选择关联企业");
      return;
    }
    setBusy(true);
    try {
      const other = Number(otherId);
      const src = direction === "parent" ? company.id : other;
      const dst = direction === "parent" ? other : company.id;
      await api.saveCompanyRelation({
        src_company_id: src,
        dst_company_id: dst,
        relation_type: relType,
        ownership_pct: pct.trim() === "" ? null : Number(pct),
        source,
        evidence_url: evidence,
        notes,
      });
      toast.success("关系已保存");
      setOtherId("");
      setPct("");
      setSource("");
      setEvidence("");
      setNotes("");
      await loadRelations(company.id);
      onSaved();
    } catch (e) {
      const msg = String((e as Error)?.message ?? e);
      toast.error(/环/.test(msg) ? "该关系会形成环，已拒绝" : `保存失败：${msg}`);
    } finally {
      setBusy(false);
    }
  };

  const removeRelation = async (id: number) => {
    try {
      await api.deleteCompanyRelation(id);
      toast.success("关系已删除");
      await loadRelations(company.id);
      onSaved();
    } catch (e) {
      toast.error(`删除失败：${String((e as Error)?.message ?? e)}`);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[680px]! sm:max-w-[680px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>企业档案与关系 · {company.name}</SheetTitle>
          <SheetDescription>
            维护企业档案字段与上下级/投资关系；层级类关系参与组织架构树与「含下级公司」筛选，并自动防环。
          </SheetDescription>
        </SheetHeader>
        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          <div>
            <div className="mb-2 font-medium text-sm">档案</div>
            <FieldGroup>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="co-org-type">组织类型</FieldLabel>
                  <Input
                    id="co-org-type"
                    placeholder="集团 / 子公司 / 政府 / 医院…"
                    value={orgType}
                    onChange={(e) => setOrgType(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="co-industry">行业</FieldLabel>
                  <Input id="co-industry" value={industry} onChange={(e) => setIndustry(e.target.value)} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="co-website">官网</FieldLabel>
                  <Input id="co-website" value={website} onChange={(e) => setWebsite(e.target.value)} />
                </Field>
                <Field>
                  <FieldLabel htmlFor="co-importance">重要性（1–5）</FieldLabel>
                  <Select value={importance} onValueChange={setImportance}>
                    <SelectTrigger id="co-importance">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {["1", "2", "3", "4", "5"].map((v) => (
                          <SelectItem key={v} value={v}>
                            {v}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
                <Field className="col-span-2">
                  <FieldLabel htmlFor="co-address">地址</FieldLabel>
                  <Input id="co-address" value={address} onChange={(e) => setAddress(e.target.value)} />
                </Field>
                <Field className="col-span-2">
                  <FieldLabel htmlFor="co-aliases">别名（逗号分隔）</FieldLabel>
                  <Input id="co-aliases" value={aliases} onChange={(e) => setAliases(e.target.value)} />
                </Field>
                <Field className="col-span-2">
                  <FieldLabel htmlFor="co-desc">描述</FieldLabel>
                  <Textarea
                    id="co-desc"
                    rows={2}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </Field>
              </div>
            </FieldGroup>
            <div className="mt-3 flex justify-end">
              <Button size="sm" onClick={() => void saveProfile()} disabled={busy}>
                保存档案
              </Button>
            </div>
          </div>

          <div>
            <div className="mb-2 font-medium text-sm">组织关系</div>
            <div className="overflow-hidden rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>上级 / 投资方</TableHead>
                    <TableHead>类型</TableHead>
                    <TableHead>下级 / 被投资方</TableHead>
                    <TableHead>持股</TableHead>
                    <TableHead className="w-10" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {relations.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell className="text-xs">{r.src_name || `#${r.src_company_id}`}</TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-[10px]">
                          {REL_TYPES.find((t) => t.value === r.relation_type)?.label ?? r.relation_type}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">{r.dst_name || `#${r.dst_company_id}`}</TableCell>
                      <TableCell className="text-xs tabular-nums">
                        {r.ownership_pct != null ? `${r.ownership_pct}%` : "—"}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-6 text-muted-foreground hover:text-destructive"
                          onClick={() => void removeRelation(r.id)}
                          aria-label="删除关系"
                        >
                          <Trash2Icon className="size-3" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {relations.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-4 text-center text-muted-foreground text-xs">
                        暂无组织关系
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>

            <div className="mt-3 rounded-md border p-3">
              <div className="mb-2 text-muted-foreground text-xs">新增关系</div>
              <div className="grid grid-cols-2 gap-2">
                <Select value={direction} onValueChange={(v) => setDirection(v as "parent" | "child")}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="parent">本企业是上级（上级 → 下级）</SelectItem>
                      <SelectItem value="child">本企业是下级（下级 ← 上级）</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Select value={otherId} onValueChange={setOtherId}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue placeholder="选择关联企业" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {others.map((c) => (
                        <SelectItem key={c.id} value={String(c.id)}>
                          {c.name}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Select value={relType} onValueChange={setRelType}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {REL_TYPES.map((t) => (
                        <SelectItem key={t.value} value={t.value}>
                          {t.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Input
                  className="h-8 text-xs"
                  inputMode="decimal"
                  placeholder="持股比例 0–100（可选）"
                  value={pct}
                  onChange={(e) => setPct(e.target.value)}
                />
                <Input
                  className="h-8 text-xs"
                  placeholder="来源（可选）"
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                />
                <Input
                  className="h-8 text-xs"
                  placeholder="证据链接（可选）"
                  value={evidence}
                  onChange={(e) => setEvidence(e.target.value)}
                />
                <Input
                  className="col-span-2 h-8 text-xs"
                  placeholder="备注（可选）"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </div>
              <div className="mt-2 flex justify-end">
                <Button size="sm" variant="outline" onClick={() => void addRelation()} disabled={busy || !otherId}>
                  添加关系
                </Button>
              </div>
            </div>
          </div>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
