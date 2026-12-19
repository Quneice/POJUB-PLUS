"use client";

import * as React from "react";

import { RadarIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";

const ENGINES = [
  { value: "fofa", label: "FOFA" },
  { value: "hunter", label: "Hunter 鹰图" },
  { value: "quake", label: "Quake 360" },
  { value: "shodan", label: "Shodan" },
];

const ENGINE_FIELDS: Record<string, { name: string; label: string; secret?: boolean }[]> = {
  fofa: [
    { name: "email", label: "Email" },
    { name: "key", label: "API Key", secret: true },
  ],
  hunter: [
    { name: "username", label: "Username" },
    { name: "api_key", label: "API Key", secret: true },
  ],
  quake: [{ name: "token", label: "Token", secret: true }],
  shodan: [{ name: "api_key", label: "API Key", secret: true }],
};

// 网络空间搜索引擎凭据卡（15c）：FOFA / Hunter / Quake / Shodan API 凭据，
// 只存本地 settings 表；GET 脱敏（仅末 4 位），保存时收到脱敏回显不覆盖原值。
export function SearchEnginesCard() {
  const [settings, setSettings] = React.useState<Record<string, Record<string, unknown>>>({});
  const [engine, setEngine] = React.useState("fofa");
  const [inputs, setInputs] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const s = await api.searchEngineSettings();
      setSettings(s);
      return s;
    } catch {
      return null;
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const cur = settings[engine] ?? {};
    const next: Record<string, string> = {};
    for (const f of ENGINE_FIELDS[engine] ?? []) {
      next[f.name] = f.secret ? "" : String(cur[f.name] ?? "");
    }
    setInputs(next);
  }, [engine, settings]);

  const configured = (eng: string) => !!settings[eng]?.configured;

  const save = async () => {
    setBusy(true);
    try {
      const body: Record<string, unknown> = {};
      for (const f of ENGINE_FIELDS[engine] ?? []) {
        const val = (inputs[f.name] ?? "").trim();
        if (f.secret) {
          if (val) body[f.name] = val;
        } else {
          body[f.name] = val;
        }
      }
      await api.saveSearchEngineSettings({ [engine]: body });
      toast.success(`${ENGINES.find((e) => e.value === engine)?.label ?? engine} 凭据已保存`);
      const fresh = await load();
      const cur = fresh?.[engine] ?? {};
      const next: Record<string, string> = {};
      for (const f of ENGINE_FIELDS[engine] ?? []) {
        next[f.name] = f.secret ? "" : String(cur[f.name] ?? "");
      }
      setInputs(next);
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setBusy(true);
    try {
      const res = await api.testSearchEngine(engine);
      if (res.ok) toast.success(`连接成功（命中样本 ${res.total ?? 0} 条）`);
      else toast.error(`连接失败：${res.error ?? "未知错误"}`);
    } catch (e) {
      toast.error(`测试失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const cur = settings[engine] ?? {};

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RadarIcon className="size-4" />
          网络空间搜索引擎
        </CardTitle>
        <CardDescription>
          配置 FOFA / Hunter 鹰图 / Quake 360 / Shodan API 凭据，供「资产库 → 导入资产」的引擎查询使用。凭据只存本地
          settings 表，页面仅显示脱敏末 4 位。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-40">
            <div className="mb-1 text-muted-foreground text-xs">平台</div>
            <Select value={engine} onValueChange={setEngine}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {ENGINES.map((e) => (
                    <SelectItem key={e.value} value={e.value}>
                      {e.label}
                      {configured(e.value) ? " ✓" : ""}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          {(ENGINE_FIELDS[engine] ?? []).map((f) => (
            <div key={f.name} className="min-w-48 flex-1">
              <div className="mb-1 text-muted-foreground text-xs">
                {f.label}
                {f.secret && (
                  <Badge variant="outline" className="ml-1.5 px-1 py-0 text-[10px]">
                    {configured(engine) ? String(cur[`${f.name}_masked`] ?? "已配置") : "未配置"}
                  </Badge>
                )}
              </div>
              <Input
                type={f.secret ? "password" : "text"}
                placeholder={f.secret ? String(cur[`${f.name}_masked`] ?? "****") : String(cur[f.name] ?? "")}
                value={inputs[f.name] ?? ""}
                onChange={(e) => setInputs((prev) => ({ ...prev, [f.name]: e.target.value }))}
              />
            </div>
          ))}
          <Button size="sm" onClick={() => void save()} disabled={busy}>
            保存
          </Button>
          <Button variant="outline" size="sm" onClick={() => void test()} disabled={busy || !configured(engine)}>
            测试连接
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
