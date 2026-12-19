---
name: saml-sso-assertion-attacks
description: >-
  SAML SSO 断言攻击手册。适用于测试签名校验、断言包装、受众限制、ACS 处理、XML 信任边界以及企业 SSO 缺陷的场景。
---

# 技能：SAML SSO 与断言攻击 — 签名校验、绑定与信任混淆

> **AI 加载指令**：当目标使用基于 SAML 的 SSO，且你需要验证断言信任（签名覆盖范围、受众与接收方检查、ACS 处理、XML 解析弱点，以及 IdP/SP 混淆）时，使用本技能。

## 1. 何时加载本技能

在以下情况加载：

- 企业 SSO 使用 SAML 请求或响应
- 你看到 `SAMLRequest`、`SAMLResponse`、XML 断言或 ACS 端点
- 登录流程涉及外部 IdP 以及浏览器 POST/重定向绑定

## 2. 高价值配置错误检查

| 主题 | 检查内容 |
|---|---|
| 签名校验 | 未签名的断言被接受、签名节点错误、签名包装 |
| 受众与接收方 | 弱化的 `Audience`、`Recipient`、`Destination` 或 ACS 校验 |
| 签发方信任 | 接受错误的 IdP 或多租户签发方混淆 |
| 重放与新鲜度 | 缺少 `InResponseTo`、弱化的 `NotBefore` / `NotOnOrAfter` 强制校验 |
| 账户映射 | 仅基于邮箱的绑定、大小写折叠、未验证属性 |
| XML 解析器行为 | SAML 文档周边的类 XXE 解析器问题或不安全转换 |

## 3. 快速研判

1. 捕获一次完整的登录往返流程。
2. 检查哪些 XML 节点被签名，以及哪些属性决定账户绑定。
3. 对比 SP 发起与 IdP 发起的流程。
4. 测试重放、篡改属性以及断言位置混淆。

## 4. 相关路线

- XML 解析器攻击深入：[XXE XML 外部实体](../xxe-xml-external-entity/SKILL.md)
- OAuth 或 OIDC SSO 替代方案：[oauth oidc 配置错误](../oauth-oidc-misconfiguration/SKILL.md)
- SSO 之后的认证边界问题：[authbypass 认证缺陷](../authbypass-authentication-flaws/SKILL.md)