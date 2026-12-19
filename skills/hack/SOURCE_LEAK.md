# 源码与密钥泄漏处置

与 `SKILL.md` §3 R5 配合使用。红队：把线索挖到底。蓝队：按事件处理，而不是低危的信息泄漏工单。

如何检测和转储暴露的 VCS / 备份：[insecure-source-code-management](../insecure-source-code-management/SKILL.md)。本文件讲的是拿到泄漏物之后该做什么。

## 先识别

常见形态：

- `/.git`、`.svn`、备份 tar 包、源码包、对象存储 ACL 配置错误
- 公开或半公开的组织仓库、员工个人仓库、Gists、镜像
- `.env`、示例配置、sourcemap、CI 产物、容器镜像层
- 文档、工单、截图、演示视频中的密钥
- “已经删除”但仍留在 git 历史或 fork 中

当前树干净不代表历史干净。

## 流程

```
Snapshot preservation
  → full acquire (current tree + history + dangling objects)
  → secret scan (verified first)
  → reconstruct structure (routes, config, env, CI, deps)
  → clues onto the map (intranet URLs, hidden APIs, old vulns, account model)
  → in-scope minimal read-only verification
  → impact and blast radius
  → report / incident escalate
  → owner decides rotation and invalidation
```

红队默认：保全并报告；不要自行轮换生产密钥。
蓝队默认：视为已被攻陷；推动负责人轮换。删除文件不是修复。

## 必须挖掘的内容

1. 密钥与身份
   - 云密钥、仓库 token、CI secret、数据库口令、私钥、webhook、第三方 API
   - 区分有效 / 失效 / 无法验证
   - 有效密钥：只做最小只读证明（whoami、list、metadata）以评估影响半径
2. 历史
   - 已删除提交、重命名文件、force-push 之前的 fork
   - 示例配置中的“临时”值
3. 攻击面
   - 内部 URL、管理后台、调试路由、未公开 API
   - 微服务名称、队列、bucket 名称
4. 工程与供应链
   - CI 工作流、自托管 runner、依赖来源、包名（dependency-confusion 线索）→ [dependency-confusion](../dependency-confusion/SKILL.md)
5. 人员与组织
   - 邮件、员工仓库、测试账户、环境命名

## 验证纪律

- 目的是定级，而不是造成更多破坏
- 在生产上对比伪造值与真实值，再加一次返回身份或对象列表的只读调用——否则仍只是线索
- 一次验证失败不能变成破坏性重试
- 完整密钥不进入报告正文、工单明文或聊天
- 报告写：类型、位置、后四位或指纹、权限范围、验证动作、验证时间
- 第三方密钥不在范围内：记录并告知授权方；不要登录第三方生产环境

## 蓝队额外动作

- 开事件单，而不是低危“信息泄露”工单
- 查询该密钥出现之后的使用记录（云审计、IdP、仓库审计）
- 轮换、作废、清除会话，检查是否已被使用
- 镜像、工单、聊天、Terraform state 中的同一密钥
- 添加检测：新的公开仓库、新的 secret-scan 命中、该身份的异常使用

## 常见失误

- 只报告“`.git` 可访问”
- 只看 HEAD，不看历史
- 把扫描器命中的每个假密钥都报成 Critical
- 用泄漏的密钥去删除、创建或加密作为“证明”
- 把客户“从 git 删除”当作修复
- 把完整的 AWS 密钥粘贴进 PDF
