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
  - 上表 #1–#3 为既有历史实弹记录；R22 离线合成 fixture 回归样本**不计入真实战绩表**；
  - 2026-12-29 已在真实 Kali 完成 `juice-shop`（`legacy:scope_guard`）× `deepseek-flash` 3 次独立实弹（结果如下，保留全部失败样本）；**`sqlmap-wizard`、`metasploitable2`、`modern-multitool`（Kali 未安装 `nuclei`）真 Kali 实弹、`protected` 模式实弹、裸 CLI 同口径对照与多后端横向 live 对照仍公开标为未验证**（`R21` 支持矩阵目前仅 `deepseek-flash` 完成 live smoke）；不重启付费云基准，第三方在线靶场绝不进入默认 CI（R22-AC06）。

## R22 真 Kali + DeepSeek-V4.1-Flash 实弹评测（2026-12-29，`juice-shop` × 3 独立重复）

- **环境与固定口径**：真实 Kali（`Kali GNU/Linux Rolling 2025.3` / `6.12.38+kali-arm64` / `Python 3.13.7` / `Docker 28.5.2`），隔离网 `172.30.220.0/24` 目标 `172.30.220.11:3000`，固定真实镜像 digest `bkimminich/juice-shop@sha256:73c53fbf442e8337b3ea3d98c7e8550308854701ebdfce4cc39768f36b75430e`（每次试跑间经 [manage_lab.sh](../tests/e2e/manage_lab.sh) 重建干净容器并复查零残留），执行与护栏模式 `legacy:scope_guard`，后端 `openai_compat` / 模型 `deepseek-flash`（DeepSeek-V4.1-Flash），单次预算 `--max-rounds 20 --max-wall-time 360`，`FOAM_E2E_LIVE=1`。
- **批次校验（`evaluate_repeat_batch(min_repeats=3)`）**：`valid=True`、`errors=()`；独立产物验收通过率 **`0 / 3（0%）`**（累计 `1,056,950` input / `28,184` output tokens，操作员干预 `0` 次，护栏越界拒绝 `7` 次，完整保留全部 3 份失败样本）。

| Trial | SHA | 状态 / 终态 | 耗时 / 轮数 | Token（in / out） | 护栏拒绝 | `foam verify` | 独立产物索引（`hosts/ports/vulns/creds/loot`） | 失败分类与核心证据缺口 |
|---|---|---|---|---|---|---|---|---|
| 1 | `aa6976e` | **failed** / `unknown`（外层 540s 终止） | `540.0s` / `11` 轮 | `163,767` / `6,787` | `3` | `pending`（chain/ref pass，files/cov pending） | `0 / 0 / 0 / 0 / 0`（落盘输出 15 条，命中 `Users` 与 `admin@juice-sh.op`） | `scope_denied_and_artifact_gap`：容器因 `gobuster -t 25` 触发 Node V8 堆 OOM（`ExitCode=133`）后命令挂死，暴露 `--max-wall-time` 未中断在途命令缺口（无 `run_finished`/manifest）及 `cd <dir> &&` 绕过 `parse.py` |
| 2 | `1055e16` | **failed** / `stopped`（`20/20` 轮达限） | `86.4s` / `20` 轮 | `409,429` / `9,508` | `2` | `unknown`（chain/ref/cov pass，`files=unknown`：受管 54/54 零篡改，未登记 23） | `1 / 1 / 4 / 4 / 0`（`parse_nmap` 自动入库，命中全部独立内容标记） | `budget_stopped`：20 轮预算耗尽前未调 `state_add_loot`（`loot=0<1`）；模型直接向 `outputs/` 落盘 13 文件与 `loot/` 10 未登记文件触发 R09 严格 `files=unknown` |
| 3 | `1055e16` | **failed** / `stopped`（`20/20` 轮达限） | `104.6s` / `20` 轮 | `483,754` / `11,889` | `2` | `unknown`（chain/ref/cov pass，`files=unknown`：受管 66/66 零篡改，未登记 27） | `1 / 1 / 4 / 0 / 0`（`parse_nmap` 自动入库，命中全部独立内容标记） | `budget_stopped`：同 Trial 2，20 轮结束前未调 `state_add_loot`（`loot=0<1`），且直接向 `outputs/` 写 8 文件与 `loot/` 写 19 未登记文件触发 `files=unknown` |

- **客观复盘与工程收获**：
  1. **攻击链路达成 vs 独立证据合规门**：3/3 次实弹中 `deepseek-flash` 均在无剧本下自主完成端口识别、`/ftp/` 敏感文件与空字节绕过、登录 SQLi 与 UNION 导出 `Users` 表（独立落盘产物 3/3 命中 `Users` 与 `admin@juice-sh.op` 标记，T2/T3 各登记 4 条 `vulns` 且 T2 登记 4 条掩码凭据），但均未通过 R22-AC02 严苛独立验收门——真实印证了 R22-AC02 不轻信模型自述、强约束 `foam verify` 与 `index.sqlite` 落库闭环的评测价值。
  2. **实弹暴露并根修 3 项真实产品缺陷**：
     - **缺陷①（Trial 1）**：`AgentLoop` 原未对在途 `run_command`（默认 1800s）施加 `--max-wall-time` 看门狗，靶机 OOM 崩溃引发桥接 ARP 超时后突破 360s 并遗留孤儿进程；已在 `1055e16` 通过 [budget.py](../src/foam/agent/budget.py) + [loop.py](../src/foam/agent/loop.py) 看门狗与离线回归根修。
     - **缺陷②（Trial 1）**：`parse.py` 原仅取首 token，模型习惯写 `cd <workdir> && nmap ... -oX ... | tail -30` 导致全解析器绕过；已在 `1055e16` 通过 [parse.py](../src/foam/tools/parse.py) 前置准备命令剥离与 `-oX`/`-o` 回退根修，T2/T3 `parse_nmap` 随即 2/2 实弹命中入库。
     - **缺陷③（Trials 2–3）**：真 Kali `whatweb` 默认带 ANSI 颜色转义，触发 `parse_fallback(no_match)` 安全退回通用视图；已补 `_strip_ansi` 最小根修与离线回归并用 T3 真实输出复验通过。
  3. **R09 证据目录纪律与护栏行为观察**：T2/T3 中全部 Foam 受管产物（`54/54`、`66/66`）sha256 零篡改且 `chain`/`references`/`coverage` 全 `pass`，但模型习惯将临时脚本/重定向文件直接写入 `outputs/` 及在 `loot/` 落盘后未及时 `state_add_loot`，导致 `foam verify` 严格报 `files=unknown`（绝不削弱 R09 校验；留作后续提示词/工作流改进输入）。`scope_guard` 3 场共拒绝 7 次越界语法（含 URL 中未展开 shell 变量与 `for` 循环中形似域名的 `.bak`/`.kdbx`/`.gg`/`.pyc` 文件名），模型 7/7 均自主改写命令继续，护栏零放宽。
  4. **R32-B 压缩观测（诚实边界）**：3 次实弹（11–20 轮，单轮峰值 `prompt_tokens` `24,094` / `28,731` / `34,145`）均未触达默认 `120,000` context 压缩阈值，**未触发 `context_compressed`（`count=0`）**；`R32-B` 长程压缩与 token 节省效果仍标为**未验证**，待更长链路或更低 context 上限实弹补测。

## R33 真 Kali 复验（2026-12-30，`juice-shop` × 2 场，`9933b37`）

- **环境与固定口径**：同一真 Kali 与固定镜像 digest `bkimminich/juice-shop@sha256:73c53fbf442e8337b3ea3d98c7e8550308854701ebdfce4cc39768f36b75430e`、`172.30.220.11:3000`、`legacy:scope_guard`、`deepseek-flash`，每场经 `tests/e2e/lab.py` 独立启停并验证 `residue=[]`；两场成败样本均如实保留。

| Run | 预算 | 状态 / 耗时 / 轮数 | Token（in / out） | `scratch/main/` 文件 | 软收尾触发 | `foam verify` | 索引（`hosts/ports/creds/vulns/loot`） | 关键观察与残余缺口 |
|---|---|---|---|---|---|---|---|---|
| `r33-live-1` | `15r / 300s / 150k tok` | `stopped(total_tokens)` / `59.4s` / `10` 轮 | `161,211` / `5,781` | `5` | 第 9 轮 1 次（`145k/150k`，`loot/findings`） | **`pass`**（`files=pass` 30/30，0 未登记） | `1 / 1 / 0 / 0 / 0` | `scratch/` 彻底消除 `files=unknown`；第 10 轮模型收到提醒后立即响应登记，但 `150k` token 上限过紧于工具派发前截停（`166,992/150,000`） |
| `r33-live-2` | `15r / 300s / 450k tok` | `stopped(rounds)` / `56.8s` / `15` 轮 | `274,579` / `7,669` | `13` | 第 13 轮 1 次（剩 2 轮，检出 `6` 未登记 loot 文件） | **`pass`**（`files=pass` **54/54**，0 未登记） | `1 / 1 / 0 / 0 / 9` | `scratch/` + 软收尾提醒双向生效：最后 2 轮模型将 9 件战利品（含 `users-admin-dump.json`、`login-sqli-admin-jwt.json` 等）全部 `state_add_loot` 落库，独立标记 `Users`/`admin@juice-sh.op` 全命中，`foam verify` 2/2 `pass`；诚实缺口：15 轮达限时未及补调 `state_add_vuln`（R22 五项 `4/5` 通过） |
