---
name: file-access-vuln
description: >-
  文件访问与上传工作流的 P1 类别路由入口。用于测试下载端点、文件路径、
  本地文件包含、上传流程、预览管线、归档提取或存储与共享边界。
---

# 文件访问路由

这是一个路由入口，针对文件系统路径、下载端点、上传管线以及文件预览处理等场景。

## 何时使用

- 参数、文件名、下载端点或导入流程会直接影响文件路径
- 目标支持上传、预览、转码、提取、共享、下载或通过代理进行文件访问
- 你需要判断这属于路径遍历/LFI 问题，还是上传校验/处理链问题

## 技能地图

- [路径遍历 LFI](../path-traversal-lfi/SKILL.md)：路径遍历、文件读取、wrapper 滥用、include 链
- [不安全文件上传](../upload-insecure-files/SKILL.md)：上传校验、存储路径、处理链、覆盖风险、预览/共享边界

## 推荐流程

1. 首先确定入口点是路径参数、下载端点还是上传工作流
2. 然后定位问题出现在接收、存储、处理还是提供文件阶段
3. 小型路径链和上传绕过样本已合并到主题技能中；无需单独的 payload 入口

## 相关类别

- [injection-checking](../injection-checking/SKILL.md)
- [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md)