---
name: api-sec
description: >-
  API 安全入口 P1 类别路由。在进入任何更深入的 API 主题技能之前，用于在
  API 侦察、授权、token 滥用与隐藏参数工作流之间做选择。
---

# API 安全路由

这是 API 安全测试的路由入口。

先使用本技能判断 API 问题主要属于侦察/文档、对象授权、token 信任，还是 GraphQL/隐藏参数，然后再路由到更深入的主题技能。

## 何时使用

- 目标暴露 REST API、移动端后端或 GraphQL 端点
- 在深入具体主题前，你需要确定 API 测试顺序
- 你希望将对象授权、JWT、GraphQL 与隐藏字段作为独立轨道处理

## 技能地图

- [API 侦察（含文档/Schema）](../api-recon/SKILL.md)：前端接口采集、OpenAPI/Swagger、版本漂移、隐藏文档
- [API 授权与 BOLA](../api-authorization-and-bola/SKILL.md)：BOLA、BFLA、方法滥用、隐藏可写字段
- [API 认证与 JWT 滥用](../api-auth-and-jwt-abuse/SKILL.md)：bearer token、请求头信任、claim 滥用、速率限制绕过
- [GraphQL 与隐藏参数](../graphql-and-hidden-parameters/SKILL.md)：introspection、批处理、未文档化字段、隐藏参数

## 快速分类

| 观察 | 路由 |
|---|---|
| 存在 Swagger 或 OpenAPI | [api-recon](../api-recon/SKILL.md) |
| ID 出现在 URL、JSON、请求头或 GraphQL 参数中 | [api-authorization-and-bola](../api-authorization-and-bola/SKILL.md) |
| 流量中可见 JWT token | [api-auth-and-jwt-abuse](../api-auth-and-jwt-abuse/SKILL.md) |
| 存在 `/graphql` 或批量 JSON 数组 | [graphql-and-hidden-parameters](../graphql-and-hidden-parameters/SKILL.md) |
| 注册、登录或个人资料更新接受额外字段 | 先 [api-authorization-and-bola](../api-authorization-and-bola/SKILL.md)，再 [api-auth-and-jwt-abuse](../api-auth-and-jwt-abuse/SKILL.md) |

## 推荐流程

1. 从暴露的端点与文档资产开始
2. 然后评估对象级与功能级授权
3. 接着评估 token、请求头、签名与速率限制边界
4. 如果存在 GraphQL 或复杂 JSON，继续处理隐藏字段与 schema 滥用

## 相关类别

- [auth-sec](../auth-sec/SKILL.md)
- [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md)
- [recon-for-sec](../recon-for-sec/SKILL.md)