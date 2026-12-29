# @nexusclaw/mcp-hitl-write-gate

零外部运行时依赖的 Node.js 24+ Model Context Protocol (MCP) 服务端，实现 NexusClaw 人工在环（HITL）企业级写操作闸门：风险分级、规范化 SHA-256 防 TOCTOU 参数篡改、重试熔断器、一键确定性回滚与哈希链审计防篡改校验。

## 适用边界说明（请先阅读）

- **不建议使用的场景：** 如果您只是在做 1-2 周原型验证（POC）、纯只读问答助手，或写错无资金与业务后果的个人自动化任务，使用 Dify、Coze、n8n 等轻量工具配合简单二次确认节点更轻便高效。
- **建议使用的场景：** 面向生产级企业写操作流程（例如：某头部定制家居企业的生产订单折扣审批写入、某医疗设备企业的区域经销商授信额度与返利调整），必须落实人工审批、职责分离（申请人与审批人互斥）、审批后参数防篡改（防 TOCTOU）、失败熔断、一键快照回滚与不可篡改审计链。
- **部署说明：** 本参考服务默认在进程内存中保存工单、变更前快照与 SHA-256 审计链以实现零依赖开箱即用；多副本生产环境应将引擎语义接入事务型数据库与只追加（append-only / WORM）审计存储。

## 核心能力

### MCP 工具（Tools）

| 工具名 | 功能说明 |
| --- | --- |
| `propose_write_action` | 对写操作进行风险分级（`low` / `medium` / `high` / `critical`），捕获不可变写前快照，计算规范化 SHA-256 `paramsHash`，创建带 TTL 与重试预算的待审批工单并写入审计链。 |
| `decide_approval` | 记录人工审批决定（`approve` / `reject`），对中高风险写操作强制执行职责分离（禁止申请人自审），并将审批记录写入哈希链。 |
| `execute_approved_action` | 严格校验审批状态、TTL 有效期、规范化 SHA-256 `paramsHash` 严格一致（阻断审批后参数篡改 / TOCTOU 攻击）及重试熔断器；校验通过后写入新状态并追加不可变 `EXECUTE_WRITE` 审计条目。 |
| `rollback_action` | 一键将目标记录确定性还原为提案阶段捕获的写前快照，并追加 `ROLLBACK_WRITE` 审计条目。 |
| `verify_audit_chain` | 对全量审计账本逐条重算并验证序号连续性、`prevHash` 链式关联与 SHA-256 `entryHash` 完整性（支持校验实时账本或外部传入账本副本）。 |

### MCP 资源与提示模板

- **Resource：** `hitlgate://audit/latest`（`application/json`）—— 最新 SHA-256 审计链条目、实时完整性校验结果及活跃工单统计。
- **Prompt：** `prepare_approval_brief` —— 生成面向审批人的结构化决策简报（风险等级、变更前后对比、`paramsHash` 承诺值、TTL 窗口与回滚路径）。

## 快速开始

运行环境要求 Node.js >= 22.0.0（已在 Node.js v24.10.0 验证），零外部 npm 依赖。

```bash
# 直接通过 stdio 启动
node ./bin/server.mjs

# npm 发布后可通过 npx 一键启动
npx -y @nexusclaw/mcp-hitl-write-gate

# 运行单元测试与真实子进程 stdio JSON-RPC 集成测试
npm test
```

### Claude Code / Cursor 配置示例

```json
{
  "mcpServers": {
    "nexusclaw-hitl-write-gate": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-hitl-write-gate"]
    }
  }
}
```

### Docker 运行

```bash
docker build -t nexusclaw/mcp-hitl-write-gate:1.0.0 .
docker run -i --rm nexusclaw/mcp-hitl-write-gate:1.0.0
```

## 开源许可

MIT — [NexusClaw](https://nexusclaw.cn)
