---
name: api-authorization-and-bola
description: >-
  API 授权与 BOLA 测试手册。当 API 暴露对象标识符、嵌套资源、隐藏的可写字段，或功能级授权较弱时使用。
---

# SKILL：API 授权与 BOLA — 对象访问、功能访问与批量赋值

> **AI 加载指令**：当 API 暴露对象 ID、嵌套资源或角色敏感功能，且你需要一条聚焦的授权测试路径（BOLA、BFLA、方法滥用与隐藏字段控制）时，使用本技能。

## 1. 核心测试循环

1. 创建 Account A 与 Account B。
2. 以 Account A 身份捕获创建、读取、更新、删除流程。
3. 使用 Account B 的 token 重放。
4. 测试同级端点、嵌套端点以及替代 HTTP 动词。

## 2. 测试面

| 面 | 示例 |
|---|---|
| 对象读取 | `/api/v1/orders/123` |
| 嵌套对象 | `/api/v1/users/1/invoices/9` |
| 管理或内部功能 | `/api/v1/admin/users` |
| 更新路径 | `PUT`, `PATCH`, `DELETE` 变体 |
| 隐藏 JSON 字段 | `role`, `org`, `verified`, `tier` |

## 3. 快速 payload

```json
{"role":"admin"}
{"isAdmin":true}
{"org":"target-company"}
{"verified":true}
```

## 4. 测试者常遗漏的点

- 请求头、cookie、GraphQL 参数以及嵌套对象中的对象 ID
- 共用同一路由但授权更弱的替代方法
- 存在父级检查，但子资源检查缺失
- 管理文档透露额外的可写字段

## 5. 后续路由

- JWT 或 token 层滥用：[API 认证与 JWT 滥用](../api-auth-and-jwt-abuse/SKILL.md)
- GraphQL 与隐藏参数发现：[graphql 与隐藏参数](../graphql-and-hidden-parameters/SKILL.md)
- API 之外的更广泛 IDOR 模式：[IDOR 破坏对象授权](../idor-broken-object-authorization/SKILL.md)