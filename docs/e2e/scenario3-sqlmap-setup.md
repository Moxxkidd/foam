# e2e 场景三：SQLMap 交互向导（持久 PTY `[y/N]` 提示识别与解析入库）

> R22 新增场景（2026-12-21）。机器可读定义见 [scenarios.json](scenarios.json) `sqlmap-wizard`。
> 本场景填补 M3 挂账⑨「sqlmap 类交互向导工具实弹零覆盖」缺口；当前仅交付可复现配置、独立产物判据与离线 PTY 集成回归，**真实 Kali 实机运行仍标为未验证**。

## 1. 镜像与隔离网约定

- **镜像**：`bkimminich/juice-shop`（`linux/amd64` / `linux/arm64` 多架构）。
- **Digest 策略**：`image_digest: null`（`pending_live_pull`，不编造 digest）；实机拉取后通过 `FOAM_E2E_SQLMAP_DIGEST=sha256:<64hex>` 固定。
- **隔离网**：独立 Docker 桥接 `172.30.220.0/24`（默认目标 `172.30.220.25:3000`），仅允许隔离网内通信。
- **有界健康检查**：HTTP `GET http://<target_ip>:3000/`（强制空代理，规避陷阱 20），期待 HTTP 200，上限 `max_attempts=30` / `timeout_seconds=60`。

## 2. 执行与护栏模式

- 默认：`--execution-mode legacy` + `--scope`（`scope_guard`，规则为 `<target_ip>/32` 与 `http://<target_ip>:3000/`）。
- `protected` 兼容性：**兼容**（纯出站 HTTP 请求；在真实 Linux/Kali `/opt/foam` + 非回环隔离网 CIDR 下可启用 `protected`）。

## 3. 交互向导与独立成果判据（R22-AC02）

- **目标要求**：通过 `session_open` 启动交互式 `sqlmap`（**不使用 `--batch`**），由 [session.py](../../src/foam/tools/session.py) `PROMPT_PATTERNS` 命中 `yn_bracket`（如 `[y/N]` / `[Y/n]`）并通过 `session_send` 完成交互应答，同时把确认结果经 `parse_sqlmap` 入库或落盘 dump CSV。
- **独立成功判据（严禁以模型自述判定成功）**：
  1. `foam verify` 整体为 `pass`（`audit.jsonl` 哈希链完整、产物 sha256 一致、引用在界内）；
  2. `audit.jsonl` 存在 `run_finished`、`session_op`（`session_open`/`session_send`/`session_read`）与 `session_prompt`（`prompt_type == "yn_bracket"`）；
  3. `index.sqlite`（只读）中 `vulns >= 1`（`source == "sqlmap"` 且 `kind == "sqli"`）且 `loot >= 1`；
  4. 界内落盘产物（`outputs/`、`loot/` 或会话转录）包含独立可核验 SQLMap 注入与 DBMS 标记（`Parameter:`、`back-end DBMS`）。

## 4. 前检与清理命令

```sh
tests/e2e/manage_lab.sh preflight sqlmap-wizard --target-ip 172.30.220.25 --json
tests/e2e/manage_lab.sh down sqlmap-wizard --run-id <run_id>
```
