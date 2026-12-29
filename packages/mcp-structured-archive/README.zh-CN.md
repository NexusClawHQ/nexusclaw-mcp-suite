# @nexusclaw/mcp-structured-archive

零外部依赖的 Node.js 24+ Model Context Protocol（MCP）服务端，实现 NexusClaw 三维结构化企业档案模型（`orgId × storeOrRegionId × customerId`），提供不可变 SHA-256 版本哈希链、落盘前自动 PII 脱敏、严格角色与门店/大区隔离、派单前完备性审计以及脱敏交接档案导出能力。

## 适用边界说明（接入前必读）

- **何时不建议使用本服务：** 如果团队正在做 1-2 周原型验证（POC）、个人单会话效率助手或无需跨角色长周期交接的轻量问答机器人，优先采用 Dify、扣子（Coze）或 n8n 的原生会话记忆节点即可，接入成本更低。
- **何时建议使用本服务：** 当企业智能体进入多角色协同生产场景，纯聊天记录频繁丢失历史上下文或存在跨门店数据越权风险时（例如：某头部定制家居企业从一线导购咨询、户型推荐、VR 方案设计到售后上门维修的跨周期流转，或某医疗设备企业在派发售后工程师前归档远程视频诊断快照与备件 BOM 清单），适合使用本服务建立可追溯的结构化实体时间线。
- **部署边界提示：** 本参考实现默认采用进程内存存储，开箱即用且零外部依赖；用于多副本生产环境时，建议将核心引擎语义对接持久化关系型/追加日志数据库与加密对象存储。

## 核心能力

### MCP 工具清单（5 个）

| 工具名称 | 核心作用 |
| --- | --- |
| `archive_interaction` | 按 `orgId`、`storeOrRegionId`、`customerId`、`actorRole` 与 `stage` 归档结构化交互事件，落盘前自动脱敏手机号、身份证号、邮箱与银行卡号，并生成单调递增版本号与规范化 SHA-256 `contentHash`。 |
| `link_design_or_ticket_artifact` | 将版本化工件（户型推荐 `floorplan_recommendation`、VR 渲染修订 `vr_rendering_revision`、远程视频诊断快照 `remote_video_triage_snapshot`、备件 BOM `spare_part_bom`、量尺表 `measurement_sheet`）绑定到客户时间线并写入哈希链。 |
| `query_role_archive` | 强制执行角色与门店/大区隔离：`frontline_advisor` 仅限本门店；`designer` 仅限已指派设计单；`after_sales_engineer` 查看已授权客户完整技术时间线及前置设计与远程诊断记录；`regional_manager` 查看所辖大区及下属门店视图。跨门店、跨组织或未指派查询统一返回结构化 `ACCESS_DENIED`。 |
| `audit_archive_completeness` | 在售后工程师派单（`onsite_dispatch`）、设计交接（`design_handover`）或管理复核（`management_review`）前校验档案必填项、关联工件及 SHA-256 链完整性。 |
| `export_handover_dossier` | 复用与 `query_role_archive` 相同的权限闸门，为已授权人员导出脱敏且按时间线串联的交接档案（支持 `json` 与 `markdown` 格式）及导出摘要校验和。 |

### MCP 资源与提示词

- **资源（Resource）：** `archive://schema/3d-entity-model`（`application/json`）——返回三维企业档案实体模型定义、角色可见性矩阵、生命周期阶段、工件分类与实时档案计数。
- **提示词（Prompt）：** `summarize_customer_handover`——生成无原始敏感个人信息的跨角色交接摘要指令模板，引导模型梳理里程碑、关联工件与缺漏阻断项。

## 快速开始

需要 Node.js >= 22.0.0（已在 Node.js v24.10.0 验证），零外部 npm 运行时依赖。

```bash
# 直接通过 stdio 运行
node ./bin/server.mjs

# npm 发布后可通过 npx 运行
npx -y @nexusclaw/mcp-structured-archive

# 运行单元测试、进程内测试与真实子进程 stdio 往返测试
npm test
```

### Claude Code / Cursor 配置示例

```json
{
  "mcpServers": {
    "nexusclaw-structured-archive": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-structured-archive"]
    }
  }
}
```

### Docker 运行

```bash
docker build -t nexusclaw/mcp-structured-archive:1.0.0 .
docker run -i --rm nexusclaw/mcp-structured-archive:1.0.0
```

## 开源协议

Apache-2.0 — [NexusClaw](https://nexusclaw.cn)
