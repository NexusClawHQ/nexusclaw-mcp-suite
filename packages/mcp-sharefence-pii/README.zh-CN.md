# @nexusclaw/mcp-sharefence-pii

零外部运行时依赖的 Node.js 24+ Model Context Protocol (MCP) 服务端，实现 NexusClaw ShareFence 模型前 PII 脱敏网关、AES-256-GCM 会话加密保险库、基于角色的差异化还原及正则盲区审计。

## 适用边界说明（请先阅读）

- **不建议使用的场景：** 如果您正在进行 1-2 周快速原型验证（POC）、个人日常效率任务或不涉及受监管个人数据的内部演示，Dify、Coze 或 n8n 等轻量低代码工具配合基础提示词即可更快完成，无需引入独立脱敏网关。
- **建议使用的场景：** 面向多角色企业生产流程（例如：某头部定制家居企业的安装工单与收货地址协同、或某医疗设备企业的区域经销商及售后档案查询），需要在请求发送至外部大模型前执行确定性脱敏，并按调用者角色控制原文还原范围与审计留痕。
- **安全边界声明：** 本组件基于校验和算法、上下文抑制规则与结构化字段语义实现模型前脱敏与内存会话 AES-256-GCM 加密。任何单一规则层都无法覆盖非结构化自然语言中的全部隐私形态，生产环境应结合网络出口管控、持久化 KMS 密钥管理及企业合规审查协同部署。

## 核心能力

### MCP 工具（Tools）

| 工具名 | 功能说明 |
| --- | --- |
| `scan_pii` | 识别身份证号（GB11643-1999 行政区划、出生日期与模 11 校验位）、国内手机号与固话、银行卡号（Luhn 与卡段校验）、邮箱、美国 SSN（SSA 号段校验）、IBAN（ISO 13616 长度与 mod-97 校验）及 JSON 组合 PII 字段；同时主动抑制 BOM SKU、订单号、13 位毫秒级时间戳等误报。 |
| `redact_payload` | 模型前脱敏网关：将已验证 PII 替换为确定性带类型占位符（`[PII_CN_ID_01]`、`[PII_PHONE_01]`、`[PII_EMAIL_01]` 等），在保留大模型实体指代一致性的同时，将原值通过 AES-256-GCM 加密封存于会话保险库。 |
| `restore_payload` | 角色感知还原网关：`admin_compliance` 可完整还原原文，`regional_manager` 仅获得部分掩码视图，`frontline_agent` 保持占位符脱敏状态；每次调用均生成不可省略的审计记录。 |
| `audit_regex_gaps` | 将常见朴素正则方案与 ShareFence 上下文网关在同一份文本或 JSON 上并排对比，输出朴素正则漏报清单与 ShareFence 消除的误报清单。 |

### MCP 资源与提示模板

- **Resource：** `sharefence://policy/default`（`application/json`）—— 当前脱敏策略、校验算法、误报抑制规则与角色还原矩阵。
- **Prompt：** `review_outbound_document` —— 外发企业文档隐私审查结构化检查模板。

## 快速开始

运行环境要求 Node.js >= 22.0.0（已在 Node.js v24.10.0 验证），零外部 npm 依赖。

```bash
# 直接通过 stdio 启动
node ./bin/server.mjs

# npm 发布后可通过 npx 一键启动
npx -y @nexusclaw/mcp-sharefence-pii

# 运行单元测试与真实子进程 stdio JSON-RPC 集成测试
npm test
```

### Claude Code / Cursor 配置示例

```json
{
  "mcpServers": {
    "nexusclaw-sharefence-pii": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-sharefence-pii"]
    }
  }
}
```

### Docker 运行

```bash
docker build -t nexusclaw/mcp-sharefence-pii:1.0.0 .
docker run -i --rm nexusclaw/mcp-sharefence-pii:1.0.0
```

## 开源许可

MIT — [NexusClaw](https://nexusclaw.cn)
