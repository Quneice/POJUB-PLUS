---
name: phase-vuln-test-kb
description: 漏洞测试阶段知识库索引：按意图加载本阶段具体技能后再执行。
---

# 漏洞测试阶段知识库

只验证漏洞是否真实可触发并给出复现证据；不建立访问、不持久化、不提权、不横向。

## 本阶段技能索引

- `pentest-vuln-test`
- `injection-checking`
- `sqli-sql-injection`
- `xss-cross-site-scripting`
- `ssrf-server-side-request-forgery`
- `xxe-xml-external-entity`
- `ssti-server-side-template-injection`
- `cmdi-command-injection`
- `nosql-injection`
- `path-traversal-lfi`
- `upload-insecure-files`
- `file-access-vuln`
- `auth-sec`
- `authbypass-authentication-flaws`
- `api-sec`
- `api-auth-and-jwt-abuse`
- `api-authorization-and-bola`
- `idor-broken-object-authorization`
- `jwt-oauth-token-attacks`
- `oauth-oidc-misconfiguration`
- `saml-sso-assertion-attacks`
- `cors-cross-origin-misconfiguration`
- `csrf-cross-site-request-forgery`
- `clickjacking`
- `business-logic-vulnerabilities`
- `race-condition`
- `request-smuggling`
- `http-parameter-pollution`
- `http-host-header-attacks`
- `crlf-injection`
- `open-redirect`
- `web-cache-deception`
- `prototype-pollution`
- `prototype-pollution-advanced`
- `graphql-and-hidden-parameters`
- `websocket-security`
- `xslt-injection`
- `email-header-injection`
- `csv-formula-injection`
- `dependency-confusion`
- `waf-bypass-techniques`
- `ghost-bits-cast-attack`
- `bypass-401-403-techniques`
- `dangling-markup-injection`
- `csp-bypass-advanced`
- `dns-rebinding-attacks`
- `deserialization-insecure`
- `expression-language-injection`
- `http2-specific-attacks`
- `type-juggling`
- `unauthorized-access-common-services`
- `ai-ml-security`
- `llm-prompt-injection`
- `defi-attack-patterns`
- `smart-contract-vulnerabilities`
- `android-pentesting-tricks`
- `ios-pentesting-tricks`
- `mobile-ssl-pinning-bypass`

## 通用技能（本阶段可用）

- `ctf-web`
- `playwright-cli`

## 使用方式

1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。
2. 调用 `Skill("技能名")` 加载完整方法、检查清单和命令示例，再开始执行。
3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。
4. 严格执行阶段边界；越界线索写回 fact 交给规划者。
