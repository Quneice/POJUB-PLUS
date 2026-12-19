---
name: auth-sec
description: >-
  认证与授权入口 P1 类别路由。在进入任何更深入的认证主题技能之前，用于测试
  登录流程、会话、对象授权、JWT、OAuth、CORS、CSRF 与企业 SSO 弱点。
---

# 认证与授权路由

这是认证、会话与授权边界路由入口。

在深入之前，用它来判断问题主要是登录机制、对象级授权、浏览器信任边界，还是 OAuth/JWT/SAML 等身份协议。

## 何时使用

- 目标包含登录、注册、密码重置、2FA、会话、JWT、OAuth 或 SSO
- 你怀疑存在对象授权缺陷、跨租户访问、跨源读取、CSRF 或协议错误配置
- 你需要决定先测试认证还是先测试授权

## 技能地图

- [认证绕过](../authbypass-authentication-flaws/SKILL.md)：登录绕过、密码重置、2FA、枚举、暴力破解防护
- [IDOR 破坏对象授权](../idor-broken-object-authorization/SKILL.md)：IDOR、BOLA、BFLA、对象权限缺失
- [JWT OAuth token 攻击](../jwt-oauth-token-attacks/SKILL.md)：算法混淆、密钥信任问题、claim 滥用、token 伪造
- [OAuth OIDC 错误配置](../oauth-oidc-misconfiguration/SKILL.md)：redirect URI、state、nonce、PKCE、账户绑定
- [CSRF 跨站请求伪造](../csrf-cross-site-request-forgery/SKILL.md)：CSRF token、SameSite、JSON CSRF、登录 CSRF
- [CORS 跨源错误配置](../cors-cross-origin-misconfiguration/SKILL.md)：反射 Origin、带凭据跨源读取、allowlist 绕过
- [SAML SSO 断言攻击](../saml-sso-assertion-attacks/SKILL.md)：断言包装、签名验证、audience、ACS 边界

## 推荐流程

1. 首先确认认证模型与会话边界
2. 然后确认对象级与功能级授权
3. 接着转向 token、跨源与协议细节
4. 如果存在企业联邦，继续处理 OAuth、OIDC 或 SAML 主题

## 相关类别

- [api-sec](../api-sec/SKILL.md)
- 默认凭据、用户名变体、字典规模与端口重点整合在 [authbypass-authentication-flaws](../authbypass-authentication-flaws/SKILL.md)