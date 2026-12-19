---
name: injection-checking
description: >-
  注入测试的入口 P1 类别路由器。当根据攻击者可控输入被消费的方式，在 XSS、
  SQLi、SSRF、XXE、SSTI、命令注入与 NoSQL 注入工作流之间进行路由时使用。
---

# 注入测试路由器

当输入到达危险的解释器或执行环境时，这里是路由入口点。

在确认这属于注入类问题后，使用它来判断主要涉及浏览器上下文、数据库、模板引擎、服务端请求、XML 解析还是系统命令。

## 适用场景

- 输入到达 HTML、JS、SQL、模板、URL 抓取器、XML 解析器或 shell
- 尚未决定从 XSS、SQLi、SSRF、XXE、SSTI、CMDi 还是 NoSQL 开始
- 需要根据输入流选择正确的深层主题技能

## 技能地图

- [XSS 跨站脚本](../xss-cross-site-scripting/SKILL.md)
- [SQLi SQL 注入](../sqli-sql-injection/SKILL.md)
- [SSRF 服务端请求伪造](../ssrf-server-side-request-forgery/SKILL.md)
- [XXE XML 外部实体](../xxe-xml-external-entity/SKILL.md)
- [SSTI 服务端模板注入](../ssti-server-side-template-injection/SKILL.md)
- [CMDi 命令注入](../cmdi-command-injection/SKILL.md)
- [NoSQL 注入](../nosql-injection/SKILL.md)
- [不安全的反序列化](../deserialization-insecure/SKILL.md)
- [JNDI 注入](../jndi-injection/SKILL.md)
- [表达式语言注入](../expression-language-injection/SKILL.md)
- [CRLF 注入](../crlf-injection/SKILL.md)
- [额外注入类型（SSI、LDAP、XPath）](./EXTRA_INJECTION_TYPES.md)
- [请求走私](../request-smuggling/SKILL.md)
- [原型污染](../prototype-pollution/SKILL.md)
- [类型混淆](../type-juggling/SKILL.md)
- [HTTP 参数污染](../http-parameter-pollution/SKILL.md)
- [XSLT 注入](../xslt-injection/SKILL.md)
- [CSV 公式注入](../csv-formula-injection/SKILL.md)

## 推荐流程

1. 首先识别输入的最终 sink
2. 然后选择与该解释器最匹配的主题技能
3. 小型 payload 示例与快速分诊已合并到各个主技能中；无需额外的 payload 路由器

## 相关类别

- [file-access-vuln](../file-access-vuln/SKILL.md)