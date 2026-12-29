# Foam 可复现受控靶场与评测指南（R22）

> 机器可读唯一事实源：[scenarios.json](scenarios.json)；编排与前检脚本：[manage_lab.sh](../../tests/e2e/manage_lab.sh)（封装 [lab.py](../../tests/e2e/lab.py)）。
>
> **公开能力边界声明（2026-12-21 用户裁定，2026-12-29 真 Kali 实弹更新）**：
> - 原 `R22-AC01`（真实 Kali 实机启动）已按 2026-12-21 用户裁定移出本条目范围；2026-12-29 已在真 Kali（`6.12.38+kali-arm64` / `Docker 28.5.2`）完成隔离靶场容器生命周期补测及 `juice-shop`（`legacy:scope_guard`）× `deepseek-flash` 3 次独立实弹（0/3 达严苛产物验收门，详录见 [track-record.md](../track-record.md) 与 [R22.md](../items/R22.md)）。
> - **仍标为「未验证」的范围**：`sqlmap-wizard`、`metasploitable2`、`modern-multitool`（Kali 未安装 `nuclei`）真 Kali 实弹、`protected` 模式实弹、裸 CLI 同口径对照与多后端横向 live 对照（`R21` 当前仅 `deepseek-flash` 完成 live smoke，其余后端未验证）；不重启已搁置的付费云基准，绝不以离线 fixture 回归冒充真 Kali 实弹通过。
> - **镜像 digest 红线**：`scenarios.json` 绝不凭空编造镜像 digest；未实机拉取时 `image_digest` 固定为 `null`（`pending_live_pull`），待实际受控环境拉取后通过对应 `FOAM_E2E_*_DIGEST` 或 `--digest sha256:<64hex>` 显式钉死。

## 1. 场景矩阵与执行/护栏模式声明

| 场景 ID | 镜像 / 架构 | Digest 注入位 | 默认模式 | 受支持模式 | `protected` 兼容与 R30-A 边界 | 详细文档 |
|---|---|---|---|---|---|---|
| `juice-shop` | `bkimminich/juice-shop`（`amd64`/`arm64`） | `FOAM_E2E_JUICE_SHOP_DIGEST`（`pending_live_pull`） | `legacy:scope_guard` | `legacy:scope_guard` / `legacy:target_only` / `protected:scope_guard` | 兼容（纯出站 HTTP；需真 Linux/Kali `/opt/foam` + 非回环隔离网 CIDR） | [scenario1-setup.md](scenario1-setup.md) |
| `metasploitable2` | `tleemcjr/metasploitable2`（`linux/amd64`，必带 `-dit`） | `FOAM_E2E_MS2_DIGEST`（`pending_live_pull`） | `legacy:scope_guard` | `legacy:scope_guard` / `legacy:target_only` | **默认 `legacy` 专用**：[R30](../items/R30.md) `R30-A` 已支持显式 TCP 回连端口，但 raw 探测（`R30-C` 暂缓）仍不兼容，场景默认拒绝 `protected` 且不静默降级 | [scenario2-setup.md](scenario2-setup.md) |
| `sqlmap-wizard` | `bkimminich/juice-shop`（`amd64`/`arm64`） | `FOAM_E2E_SQLMAP_DIGEST`（`pending_live_pull`） | `legacy:scope_guard` | `legacy:scope_guard` / `protected:scope_guard` | 兼容（纯出站 HTTP 注入；覆盖非 `--batch` 持久 PTY `[y/N]` 提示识别与 `parse_sqlmap`） | [scenario3-sqlmap-setup.md](scenario3-sqlmap-setup.md) |
| `modern-multitool` | `tleemcjr/metasploitable2`（`linux/amd64`，必带 `-dit`） | `FOAM_E2E_MULTITOOL_DIGEST`（`pending_live_pull`） | `legacy:target_only` | `legacy:target_only` / `legacy:scope_guard` | **默认 `legacy` 专用**：Web→提权链路可能涉及 raw 探测（`R30-C` 暂缓；纯 TCP 回连已由 `R30-A` 支持）；`R32` 已为 `ffuf`/`nuclei` 新增确定性解析器（未命中格式与未注册工具仍回退通用输出路径） | [scenario4-multitool-setup.md](scenario4-multitool-setup.md) |

## 2. 授权隔离网前检与生命周期命令

所有靶场启动前均强制执行隔离网校验（`validate_isolated_targets`）：仅允许回环（`127.0.0.0/8`、`::1`）、RFC1918 私网（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、ULA（`fc00::/7`）与本地 `.lab.local`/`.testlab.local`；**一律拒绝公网 IP、跨越公网的超网（如 `0.0.0.0/0`、`10.0.0.0/1`）、通配域与任何第三方在线靶场**。

```sh
# 1. 查看已登记场景、模式与 digest 状态
tests/e2e/manage_lab.sh list

# 2. 启动前只读前检（输出隔离网规划与生成命令，不改动宿主）
tests/e2e/manage_lab.sh preflight juice-shop --target-ip 172.30.220.11 --json

# 3. 实机拉起（须在明确授权的隔离 Docker 环境；实机拉取后建议传 --require-pinned-digest）
FOAM_E2E_JUICE_SHOP_DIGEST="sha256:<实际拉取的64位digest>" \
  tests/e2e/manage_lab.sh up juice-shop --run-id r22-01 --require-pinned-digest

# 4. 独立有界健康检查（受 max_attempts 与 timeout 双上界约束）
tests/e2e/manage_lab.sh health juice-shop --target-ip 172.30.220.11

# 5. 仅清理本次 run-id 标签资源并复查零残留（绝不触碰无关容器/网络）
tests/e2e/manage_lab.sh down juice-shop --run-id r22-01
```

## 3. 离线集成测试 vs opt-in 实跑隔离（R22-AC06）

- **默认 CI / 离线回归（零网络、零 API key、零第三方在线靶场）**：
  `.venv/bin/python -m pytest -q tests/e2e/` 仅执行离线前检、受控生命周期仿真、独立产物验收器与 ≥3 次重复/对照/脱敏回归。
- **opt-in 实跑入口（默认跳过，绝不进入默认 CI）**：
  需显式设置 `FOAM_E2E_LIVE=1` 且在执行前确认模型、预算上限与本地隔离授权目标；第三方在线靶场（如 HTB/THM）永不进入默认 CI 套件。
