---
name: graphql-and-hidden-parameters
description: >-
  GraphQL 与隐藏参数测试手册。用于探索 introspection、batching、未文档化字段、隐藏参数、schema 滥用以及 GraphQL 授权缺陷。
---

# SKILL：GraphQL 与隐藏参数 — Introspection、Batching 与未文档化字段

> **AI 加载指令**：当存在 GraphQL，或 REST 文档暗示存在可选、已弃用或未文档化的字段时使用本技能。重点关注 schema 发现、隐藏参数滥用以及作为效率倍增器的 batching。

## 1. GRAPHQL 第一轮测试

```graphql
query { __typename }
query {
  __schema {
    types { name }
  }
}
```

若 introspection 受限，继续执行：

- 字段建议与基于错误的发现
- 已知类型探测，如 `__type(name: "User")`
- JS 与移动端 bundle 路由提取

## 2. 高价值 GRAPHQL 测试

| 主题 | 示例 |
|---|---|
| IDOR | `user(id: "victim")` |
| batching | 登录或对象获取操作组成的数组 |
| 隐藏字段 | 类型定义中暴露的仅管理员字段 |
| 嵌套授权缺陷 | 检查较弱的关联对象字段 |

## 3. 隐藏参数发现

寻找：

- 仅出现在管理文档而不在公开文档中的字段
- `additionalProperties` 或宽松的 schema
- 前端代码使用了比可见 UI 控件更丰富的请求体
- 携带 role、org、feature-flag 或内部过滤字段的移动端端点

## 4. 后续路由

- 若隐藏字段影响权限：[API 授权与 BOLA](../api-authorization-and-bola/SKILL.md)
- 若 GraphQL batching 改变认证或速率行为：[API 认证与 JWT 滥用](../api-auth-and-jwt-abuse/SKILL.md)
- 若端点发现不完整：[API 侦察](../api-recon/SKILL.md)