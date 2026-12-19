"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import logo from "@/assets/logo.png";

import { api } from "@/lib/api";
import { withBase } from "@/lib/base-path";

import { CONSOLE_DOMAINS, domainForPath } from "./console-nav";
import { useNavLabels } from "./use-nav-labels";
import { useT } from "@/lib/i18n/i18n-provider";

export function ConsoleRail() {
  const pathname = usePathname();
  const { domainLabel } = useNavLabels();
  const { t, tf } = useT();
  const activeId = domainForPath(pathname).domain.id;
  const [workers, setWorkers] = React.useState<number | null>(null);

  React.useEffect(() => {
    let alive = true;
    const tick = () => {
      void api
        .sidebarStatus()
        .then((r) => {
          if (alive) setWorkers(r.tasks_running);
        })
        .catch(() => undefined);
    };
    tick();
    const timer = window.setInterval(tick, 15000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, []);

  return (
    <aside className="c-rail" aria-label={tf("shell.railDomain", "作战域")}>
      <Link prefetch={false} href="/dashboard" className="c-brand" aria-label="Pojun">
        {/* 沿用原品牌标（劈星），不另造符号 */}
        {/* eslint-disable-next-line @next/next/no-img-element */}
        {/* 品牌图由模块导入（不在 public/，避免未鉴权可枚举的稳定 URL） */}
        <img src={logo.src} alt="" aria-hidden width={30} height={30} className="shrink-0" />
        {/* 发行版角标：Logo 下方（内部版同位放「内部版」，公开版为「公开版」） */}
        <span className="c-brand-tag" title={t("shell.edition")}>
          {t("shell.edition")}
        </span>
      </Link>

      <nav className="c-nav">
        {CONSOLE_DOMAINS.map((domain) => {
          const Icon = domain.icon;
          const label = domainLabel(domain);
          return (
            <Link
              prefetch={false}
              key={domain.id}
              href={domain.home}
              className="c-nav-item"
              data-active={domain.id === activeId}
              title={label}
            >
              <Icon aria-hidden />
              <span>{label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="c-rail-foot" title={tf("shell.runningWorkers", "运行中 Worker")}>
        <b className="tabular-nums">{workers ?? "—"}</b>
        <span>WORKERS</span>
      </div>
    </aside>
  );
}
