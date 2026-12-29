# @nexusclaw/mcp-digital-twin-replay

零外部依赖的 Node.js 24+ Model Context Protocol（MCP）服务端，产品化落地 NexusClaw 的 1:1 数字孪生防回退晋升飞轮：提供确定性状态快照隔离、专家标注沉淀的黄金回归用例库、策略版本逐例对比（`vN` 对比 `vN+1`）以及基于 SHA-256 哈希链的原子化晋升与回滚闸门。

## 适用边界说明（接入前必读）

- **何时不建议使用本服务：** 如果团队处于 1-2 周快速原型验证（POC）、个人探索性提示词调优或规则改动无线上回归风险的轻量场景，直接使用 Dify、扣子（Coze）或 n8n 手动调试更为高效，无需引入数字孪生回归沙箱。
- **何时建议使用本服务：** 当企业生产智能体需要持续迭代提示词、折扣阈值、大区配额审批规则或售后派单门槛，但面临“改好一个新问题却静默破坏三个存量场景或松动安全不变量”的工程痛点时（例如：某头部定制家居企业放宽 VIP 客户自动折扣上限的同时确保 15% 硬顶与常规订单审批不被破坏，或某医疗设备企业调整区域配额逻辑时确保跨区拦截不失效），推荐使用本服务建立零回退发布门禁。
- **部署边界提示：** 本参考实现默认采用进程内存保存快照、黄金用例、回放结果与 SHA-256 晋升台账，零外部依赖即可本地启动；多副本生产环境部署时，建议将快照与台账持久化至事务型数据库及只追加审计存储。

## 核心能力

### MCP 工具清单（5 个）

| 工具名称 | 核心作用 |
| --- | --- |
| `create_twin_snapshot` | 创建隔离的确定性企业数字孪生状态快照（脱敏客户状态、大区配额与基线策略版本 `vN`），并生成规范化 SHA-256 快照与策略哈希。 |
| `register_golden_case` | 将专家标注沉淀为黄金回归用例，包含输入场景、预期决策（`ALLOW` / `REQUIRE_HITL` / `BLOCK`）、安全不变量清单及存量标记 `isLegacy`。 |
| `run_regression_replay` | 在每条黄金用例执行前将数字孪生状态确定性重置为基线快照，针对候选策略 `vN+1` 运行全量回放，返回通过率、精确的新增存量回退清单（`regressions[]`）、新修复清单与安全不变量违例清单。 |
| `diff_policy_versions` | 逐条规则、逐个用例对比 `vN` 与 `vN+1` 的行为差异，输出明确的发布准入结论（`PROMOTE_ALLOWED` 或 `PROMOTE_BLOCKED`）及阻断原因。 |
| `promote_verified_version` | 仅当 `regressions.length === 0`、零安全不变量违例且全部黄金用例通过时，才原子晋升 `vN+1` 并写入 SHA-256 哈希链晋升台账；校验未通过或提交异常时保持原版本或干净回滚。 |

### MCP 资源与提示词

- **资源（Resource）：** `twin://policy/active-version`（`application/json`）——返回当前生效快照哈希、线上策略版本与规则配置、已注册黄金用例数量以及 SHA-256 晋升台账校验结果。
- **提示词（Prompt）：** `triage_regression_diff`——生成回归差异排障模板，指导工程师定位导致存量用例回退或安全不变量违例的最小规则改动并重新回放。

## 快速开始

需要 Node.js >= 22.0.0（已在 Node.js v24.10.0 验证），零外部 npm 运行时依赖。

```bash
# 直接通过 stdio 运行
node ./bin/server.mjs

# npm 发布后可通过 npx 运行
npx -y @nexusclaw/mcp-digital-twin-replay

# 运行单元测试、进程内测试与真实子进程 stdio 往返测试
npm test
```

### Claude Code / Cursor 配置示例

```json
{
  "mcpServers": {
    "nexusclaw-digital-twin-replay": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-digital-twin-replay"]
    }
  }
}
```

### Docker 运行

```bash
docker build -t nexusclaw/mcp-digital-twin-replay:1.0.0 .
docker run -i --rm nexusclaw/mcp-digital-twin-replay:1.0.0
```

## 开源协议

Apache-2.0 — [NexusClaw](https://nexusclaw.cn)
