# Trafend（流盾）设计文档

本目录是阅读 Portmaster 源码后，**用我们自己的话**整理出的设计笔记，是 Trafend 实现的唯一依据。

## 净室规则

Trafend 不打算受 Portmaster（GPLv3）约束，因此遵守以下规则：

1. **参考源码只放在项目外**：`C:\playground\_ref\portmaster`，绝不复制进本仓库。
2. **设计文档只写思路**：流程、架构、概念字段、表格、框图。不放源码片段，不逐行翻译。
3. **写代码时只看设计文档**，不同时打开参考源码。遇到问题先补设计文档，再写代码。
4. **不使用** Portmaster 的代码、驱动二进制、图标、界面素材、自整理的情报数据（intel）或 "Portmaster" 名称。
5. **第三方依赖只用宽松许可**（MIT / BSD / Apache-2.0 / ISC；LGPL 仅限动态链接），引入前检查 LICENSE。
6. Git 提交保持小步、可追溯，作为独立开发的记录。

## 文档索引

| 文档 | 内容 |
|---|---|
| [00-trafend-design.md](00-trafend-design.md) | **Trafend 自己的设计（实现依据）**：范围、架构、模块、接口、界面、里程碑、风险 |
| [01-architecture.md](01-architecture.md) | 整体架构、进程模型、模块管理、配置、更新、Pro 门控机制 |
| [02-dns-and-filterlists.md](02-dns-and-filterlists.md) | 本地 DNS、上游加密解析、缓存、拦截列表与情报数据 |
| [03-firewall-and-profiles.md](03-firewall-and-profiles.md) | 连接模型、进程识别、应用配置、判定流水线、询问弹窗 |
| [04-history-stats-pro.md](04-history-stats-pro.md) | 连接历史、流量统计、分应用隧道、付费功能清单 |
| [05-interception-layer.md](05-interception-layer.md) | 平台拦截层，以及在 macOS / Windows 上的替代方案 |

参考源码版本：safing/portmaster @ `f6d4471`（2026-11-24）
