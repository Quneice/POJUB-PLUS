---
name: oauth-oidc-misconfiguration
description: >-
  OAuth 与 OIDC 配置错误测试手册。在审查重定向 URI 处理、state 与 nonce 校验、PKCE、令牌受众、回调绑定以及身份提供方信任缺陷时使用。
---

# SKILL: OAuth 与 OIDC 配置错误 — 重定向、PKCE、作用域与令牌绑定

> **AI 加载说明**：当目标使用 OAuth 2.0 或 OpenID Connect，且你需要一份聚焦的配置错误检查清单（重定向 URI 校验、state 与 nonce 处理、PKCE 强制实施、令牌受众以及账户绑定错误）时，使用本技能。

## 1. 何时加载本技能

在以下情况下加载：

- 应用支持 `Login with Google`、GitHub、Microsoft、Okta 或其他 IdP
- 你看到 `authorize`、`callback`、`redirect_uri`、`code`、`state`、`nonce` 或 `code_challenge`
- 移动端或 SPA 客户端依赖 OAuth 或 OIDC 流程

对于令牌密码学与 JWT 头部滥用，还需加载：

- [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md)

## 2. 高价值配置错误检查项

| 主题 | 检查内容 |
|---|---|
| `state` 处理 | 缺失、静态、可预测，或未绑定到用户会话 |
| `redirect_uri` 校验 | 前缀匹配、开放重定向链式利用、路径混淆、遗留的 localhost |
| PKCE | 公共客户端缺失、未强制校验 code verifier、流程降级 |
| OIDC `nonce` | 缺失或 ID token 返回时未校验 |
| 令牌受众与签发者 | 弱 `aud` / `iss` 校验、跨客户端令牌重用 |
| 账户绑定 | 回调将攻击者身份绑定到受害者会话 |
| 作用域处理 | 授予的范围超出用户或客户端应得的权限 |

## 3. 快速分诊

1. 梳理完整流程：authorize、callback、token exchange、logout。
2. 使用篡改后的 `state`、`nonce` 和 `redirect_uri` 重放回调流程。
3. 对比 SPA、移动端和 Web 客户端，找出校验较弱的入口。
4. 检查一个提供方账户是否可以被重新绑定到另一个本地账户。

## 4. 相关路由

- CORS 或跨源令牌泄露：[cors cross origin misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md)
- XML 联合身份或企业 SSO：[saml sso assertion attacks](../saml-sso-assertion-attacks/SKILL.md)
- 大量 CSRF 的登录或绑定缺陷：[csrf cross site request forgery](../csrf-cross-site-request-forgery/SKILL.md)