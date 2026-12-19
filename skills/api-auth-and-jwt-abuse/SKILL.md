---
name: api-auth-and-jwt-abuse
description: >-
  API 认证与 JWT 滥用手册。当测试 bearer token、API key、claim 信任、请求头伪造、速率限制以及 API 认证边界弱点时使用。
---

# SKILL：API 认证与 JWT 滥用 — Token 信任、请求头技巧与速率限制

> **AI 加载指令**：当 API 依赖 JWT、bearer token、API key 或较弱的请求身份信号时使用本技能。重点放在 token 信任边界、claim 滥用、请求头伪造与速率限制绕过。

## 1. TOKEN 初筛

检查：

- `alg`, `kid`, `jku`, `x5u`
- role、org、tenant、scope 或 privilege claims
- issuer 与 audience 不匹配
- 移动端与 Web 端 token 在各产品间复用

## 2. 快速攻击选择

| 模式 | 首个测试 |
|---|---|
| `alg:none` 接受 | 带尾点的未签名 token |
| RS256 混淆 | 使用公钥作为密钥切换为 HS256 |
| `kid` 查找信任 | 在 `kid` 中做路径遍历或注入 |
| 远程密钥获取信任 | 攻击者控制的 `jku` 或 `x5u` |
| 弱密钥 | 使用针对性字典离线爆破 |

## 3. 隐藏字段与批量滥用

### 批量赋值字段选择

```text
role
isAdmin
admin
verified
plan
tier
permissions
org
owner
```

### 速率限制与批量滥用选择

```text
X-Forwarded-For: 1.2.3.4
X-Real-IP: 5.6.7.8
Forwarded: for=9.9.9.9
```

GraphQL 或 JSON 批量滥用候选：

- 登录 mutation 数组
- 使用不同 ID 的批量对象获取
- 在单个请求中重复调用密码重置或验证

## 4. 速率限制绕过家族

```text
X-Forwarded-For
X-Real-IP
Forwarded
User-Agent rotation
Path case / slash variants
```

## 5. 后续路由

- GraphQL 批量与隐藏参数：[graphql 与隐藏参数](../graphql-and-hidden-parameters/SKILL.md)
- 默认凭据与暴力破解规划：[认证绕过](../authbypass-authentication-flaws/SKILL.md)
- 完整的 JWT 与 OAuth 深度内容：[JWT OAuth token 攻击](../jwt-oauth-token-attacks/SKILL.md)
- 浏览器与 SSO 流程中的 OAuth 或 OIDC 配置缺陷：[OAuth OIDC 错误配置](../oauth-oidc-misconfiguration/SKILL.md)
- 带凭据的浏览器读取与源信任缺陷：[CORS 跨源错误配置](../cors-cross-origin-misconfiguration/SKILL.md)