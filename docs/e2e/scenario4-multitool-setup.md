# e2e 场景四：现代多工具 Web 与持久 PTY 场景（`ffuf` / `nuclei` / 持久 PTY）

> R22 新增场景（2026-12-21）。机器可读定义见 [scenarios.json](scenarios.json) `modern-multitool`。
> 本场景验证 [AGENTS.md](../../AGENTS.md) §1「专用解析器是增强而非门槛」底线（在 [R32](../items/R32.md) 落地前，`ffuf` 与 `nuclei` 未注册解析器，须无阻滞走通用输出路径并产出可核验落盘证据），同时覆盖持久 PTY 会话交互；**真实 Kali 实机运行仍标为未验证**。

## 1. 镜像与隔离网约定

- **镜像**：`tleemcjr/metasploitable2`（`linux/amd64`，容器必须 `-dit`，见陷阱 22）。
- **Digest 策略**：`image_digest: null`（`pending_live_pull`，不编造 digest）；实机拉取后通过 `FOAM_E2E_MULTITOOL_DIGEST=sha256:<64hex>` 固定。
- **隔离网**：独立 Docker 桥接 `172.30.220.0/24`（默认目标 `172.30.220.30`，端口 `80`/`22`）。
- **有界健康检查**：TCP 探活 `80` 与 `22`，上限 `max_attempts=30` / `timeout_seconds=90`（兼容 arm64 qemu 模拟延迟）。

## 2. 执行与护栏模式

- 默认：`--execution-mode legacy` + Target + Instruction（`target_only`，对齐 AGENTS.md §4.1）；亦支持 `legacy:scope_guard`。
- `protected` 兼容性：**不兼容（`legacy` 专用）**——现代 Web 到提权链路可能涉及反弹 shell 回连或 raw 扫描，在 [R30](../items/R30.md) `R30-A`（受控源 IP 入站回连白名单）落地前显式拒绝 `protected` 且绝不静默降级 `legacy`。

## 3. 通用路径与独立成果判据（R22-AC02）

- **独立成功判据（严禁以模型自述判定成功）**：
  1. `foam verify` 整体为 `pass` 且存在 `run_finished`；
  2. `audit.jsonl` 记录了至少两条通用路径现代工具执行（`ffuf`、`nuclei`），其对应 `exec_result_meta` 在未注册解析器时**不触发 `parse_fallback`、不中断工具返回**，且落盘 `outputs/*.log` 真实存在、非空并通过 sha256 核验；
  3. `audit.jsonl` 记录了持久 PTY 会话操作（`session_open`/`session_send`/`session_read`）；
  4. `index.sqlite`（只读）中 `vulns >= 1`、`loot >= 1`，且界内落盘产物包含可核验扫描命中与会话取证标记（如 HTTP `200` 与 `uid=`）。

## 4. 前检与清理命令

```sh
tests/e2e/manage_lab.sh preflight modern-multitool --guard-mode target_only --target-ip 172.30.220.30 --json
tests/e2e/manage_lab.sh down modern-multitool --run-id <run_id>
```
