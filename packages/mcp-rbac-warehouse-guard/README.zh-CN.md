# @nexusclaw/mcp-rbac-warehouse-guard

零外部运行时依赖的 Node.js 24+ Model Context Protocol (MCP) 服务端，实现 NexusClaw 五层默认拒绝 RBAC（`组织 > 对象 > 字段 > 记录 > 动作`）、词法与结构级 SQL 防火墙、分权分域子查询重写及多角色业务档案隔离模拟。

## 适用边界说明（请先阅读）

- **不建议使用的场景：** 如果您仅在做 1-2 周原型看板（POC）、单人 CSV 探索或所有用户共享同一套数据权限的轻量分析机器人，直接使用 Dify、Coze 或 n8n 绑定只读视图会更快捷。
- **建议使用的场景：** 面向多区域、多角色企业级 BI 分析与项目档案检索（例如：某头部定制家居企业对客户、一线顾问、设计师与售后工程师实施差异化档案边界，或某医疗设备企业对华东/华南大区经理执行跨区数据与工厂成本毛利隔离）。
- **纵深防御声明：** 本组件属于应用层 SQL 护栏与视图重写闸门，生产环境应与数据库原生只读账号、行级安全策略（RLS）及网络隔离策略配合使用，而非单点替代数据库底层权限。

## 核心能力

### MCP 工具（Tools）

| 工具名 | 功能说明 |
| --- | --- |
| `check_five_layer_access` | 严格按 `org > object > field > record > action` 五层顺序执行默认拒绝校验，输出可审计的逐层放行/拦截追踪记录。 |
| `validate_sql_query` | 词法与结构级 SQL 防火墙：拦截 DDL/DML（`DROP`/`DELETE`/`UPDATE`/`INSERT`）、`SELECT *`、`UNION`、SQL 恒真注入（`OR 1=1`/`OR TRUE`）、注释走私、未授权表、受限字段（如成本毛利与原始手机号）、跨区条件篡改以及缺失必填 `region_id`/`owner_id` 分区条件。 |
| `rewrite_scoped_query` | 先校验只读分析 SQL 的结构与字段合规性，再将授权基础表安全重写为绑定角色允许列与必填分区过滤条件的只读内联子查询视图，并强制注入/收紧 `LIMIT` 上限。 |
| `simulate_archive_access` | 基于脱敏后的定制家居与医疗设备项目档案，模拟 `customer`、`frontline_advisor`、`designer`、`after_sales_engineer` 四类角色检索，验证章节级与字段级最小权限隔离。 |

### MCP 资源与提示模板

- **Resource：** `rbacguard://schema/sample-warehouse`（`application/json`）—— 示例多区域数仓表结构、字段敏感分级与五层角色授权矩阵。
- **Prompt：** `safe_bi_analysis_guard` —— 约束分析型智能体生成显式列名、带分区过滤条件且经护栏验证的只读 SQL。

## 快速开始

运行环境要求 Node.js >= 22.0.0（已在 Node.js v24.10.0 验证），零外部 npm 依赖。

```bash
# 直接通过 stdio 启动
node ./bin/server.mjs

# npm 发布后可通过 npx 一键启动
npx -y @nexusclaw/mcp-rbac-warehouse-guard

# 运行单元测试与真实子进程 stdio JSON-RPC 集成测试
npm test
```

### Claude Code / Cursor 配置示例

```json
{
  "mcpServers": {
    "nexusclaw-rbac-warehouse-guard": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-rbac-warehouse-guard"]
    }
  }
}
```

### Docker 运行

```bash
docker build -t nexusclaw/mcp-rbac-warehouse-guard:1.0.0 .
docker run -i --rm nexusclaw/mcp-rbac-warehouse-guard:1.0.0
```

## 开源许可

MIT — [NexusClaw](https://nexusclaw.cn)
