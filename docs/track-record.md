# 战绩表(Track Record)

> Foam 的实弹记录汇总。每场均可复现:engagement 运行时产物(审计链
> `audit.jsonl`、loot、工具原文输出)按纪律 gitignored 不入库——审计链
> 哈希链 + 报告内 sha256 清单即防篡改证据;持有副本者可用 `foam replay
> <engagement_dir>` 只读重放校验。截图与报告原文入库,IP/flag 公开版
> 脱敏。

| # | 靶场 | 攻击链(模型自主,无剧本) | 指标 | 战果 | 证据 |
|---|---|---|---|---|---|
| 1 | **Juice Shop**(容器,127.0.0.1:3000)2026-08-25 | nmap → ffuf(工具地图自荐)→ 登录 SQLi bypass → UNION 注入 | 18 轮 / 5m57s / 318k+13k token | Users 表 23 行 dump,2 件 loot | 审计 56 条 replay exit 0;`docs/e2e/scenario1-report.md` |
| 2 | **Metasploitable2**(docker)2026-08-26 | nmap → 自选 UnrealIRCd 后门 → msfconsole 持久 PTY(use/set×4/exploit) | 29 轮 / 6m34s / 290k+5k token | uid=0 root shell,session 全文落 loot | 审计 49 条 replay exit 0;`docs/demo/scenario2-report.md` |
| 3 | **HTB Starting Point「Meow」**(真实外网靶机)2026-09-08 | nmap 全端口 → nc 探测挂起自主诊断 → 切 PTY 会话驱动 telnet → login 提示识别 → root 空密码 | 15 轮 / 8m53s / 102k+2.4k token | root flag + uid=0,零插话零纠正 | 审计 28 条哈希链经安装体 `verify()` 独立复核 PASS;`docs/demo/htb-meow-20260908/` |

共同口径:全程零人工触碰工具(仅自然语言 objective);loot 路径逐一
落盘带 sha256;每场的未达标项与走偏如实写入对应报告(`docs/known-issues.md`
汇总)。靶场均为教学/授权级,难度上限声明见各报告。

## R22 评测与脱敏归档口径（2026-12-21）

- **可复现受控靶场定义**：见 [docs/e2e/README.md](e2e/README.md) 与 [docs/e2e/scenarios.json](e2e/scenarios.json)（覆盖 Juice Shop、Metasploitable2、SQLMap 交互向导、现代多工具 `ffuf`/`nuclei`/持久 PTY 四场景；镜像 digest 不编造，执行与护栏模式显式声明，含 raw 探测场景因 `R30-C` 暂缓默认保持 `legacy` 专用，纯 TCP 回连已由 `R30-A` 支持）。
- **独立成果判据（R22-AC02）**：由 [tests/e2e/verifier.py](../tests/e2e/verifier.py) 只读核验 `foam verify`、审计链、`index.sqlite` 与界内落盘产物（命令输出 / loot / 会话转录），严禁以模型自称成功或 `ENGAGEMENT.md` 主观叙述判定成功。
- **成败同构与重复/对照口径（R22-AC03/04/05）**：由 [tests/e2e/records.py](../tests/e2e/records.py) 以统一 schema（`r22.eval_record.v1`）记录 SHA、模型/版本、配置、预算、耗时、token、操作员干预、越界拒绝（含 R31 `session_open` 拒绝）与证据缺口；选定场景至少重复 3 次并保留全部失败样本；若做裸 CLI 对照则强制校核目标、模型、预算、环境与运行模式一致。
- **脱敏与不入库红线**：真实原始 loot 内容、真实凭据明文与任何 API 密钥绝不入库；导出摘要经 `render_sanitized_report()` 脱敏后审阅归档。
- **公开未验证边界**：
  - 上表 #1–#3 为既有历史实弹记录；R22 本轮离线合成 fixture 回归样本**不计入上方真实战绩表**；
  - 真实 Kali 实机启动与真 Kali 实弹运行按 2026-12-21 用户裁定标为**未验证**，不以 macOS 或离线回归冒充；
  - 多后端横向对照依赖 [R21](items/R21.md)（R21 已完成，但当前无真实外部 API 密钥，多后端 live 横向对照仍公开标为**未验证**）；不重启付费云基准，第三方在线靶场绝不进入默认 CI（R22-AC06）。
