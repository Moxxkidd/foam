# 证据复核与确定性 PoC 构造避坑参考

> 聚焦反自证红线、正例+等价负对照差分设计与可复现证据链(非固定流程)。

## 不可协商的反自证纪律

- **严禁自证 `verified`**：任何模型或子代理调用 `state_add_vuln` / `state_add_cred` 时，只能登记 `verification_status="unverified"`（或 `unknown`）。`verified` 状态永久保留给人工 `/verify-finding`（`operator`）或脱离模型上下文运行的确定性独立 PoC 复验器（`harness_poc_verifier`）。
- **必须提供等价无害负对照（Negative Control）**：
  - 构造可复现请求与 `poc_spec_json` 时，除攻击载荷正例（positive）外，还须设计结构等价的无害基线请求（negative）；
  - 仅当「正例命中预期差异特征」**且**「等价负对照不命中同一特征」时，该 PoC 才具备排除泛错误页/统一回退页假阳性的能力。

## 常见复核坑点

- **状态依赖与脏环境**：先确认复现是否依赖一次性 CSRF token、已过期会话或前序写入副作用；复现步骤须写明前置条件且保持最小副作用。
- **证据文件界内性与完整性**：所有引用进 `evidence_refs` 的文件须为 engagement 目录下已落盘的常规文件（如 `outputs/` 中的工具原始输出或已登记 `loot/`）；禁止捏造不存在的路径或省略关键响应头/状态码。
- **严重度与修复建议克制准确**：基于实际证实的影响面填写 `severity` 与可落地的 `remediation`，不夸大未证实的连锁利用效果。
