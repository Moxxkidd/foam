# 路线图与 R16–R32 去重瘦身及战力重排评估（2026-11-30）

评估基线：`0886c3f`（`main`；R01–R15、R20-A、R16-A/B、R28、R29 已完成；最近一次产品基线测试为 R16-A/B 沙盒外 `1046 passed, 41 skipped`）。
范围：路线图、版本清单（v0.3.0 / v0.4.0 / v0.4.x / deferred）及 R16–R30 开发文档；对照 2026-11-23 至 2026-11-30 最新入库代码复核重复建设与 [AGENTS.md](../../AGENTS.md) §1（`1+1 ≫ 2`）目标效能。
性质：纯方案优化与跨文档契约对齐，不修改产品代码，不重跑产品测试，亦不将历史测试结果标为本次新跑。本文保留评估时点结论，后续实施状态以版本清单和各 R 文档为准。

## 1. 总体结论

前序波次（v0.1.2 → v0.1.3 → v0.2.0 + R29 真 Kali 验收 + Strix `Target + Instruction` 直入体验）已建立扎实的审计、生命周期收口与隔离底座。但对照 `0886c3f` 最新代码审视剩余 R16–R30，存在两类突出问题：

1. **近期快速迭代引发新的重复建设**：`R15-C` 已落地只读结果快照与 `TaskResultScreen`，在途完成的 `R16-B` 已落地异常保全与恢复提示，`/model` 与 `probe_connection()` 已落地运行期切换与探针；继续按原规格独立建设 `R17` 新屏幕、`R18-B` 结项摘要页、`R20-C` 重启找回、`R21-C` 复杂自动切换、`R23-B/C` 工具磁盘缓存与子进程探测、`R24-B` 本地 Web Viewer，将造成约 35%–40% 的冗余工程与多套平行读模型。
2. **资源投入与 `1+1 ≫ 2` 核心目标失衡**：剩余必选排期过度集中于外围 TUI 壳层，自 2026-09-08（HTB Meow）以来近 3 个月缺乏真实靶场端到端实弹反馈（`R22` 排在最后）；重资产打造的 `protected` 模式因不支持反弹回连与域名绑定而难以进入常规渗透工作流，却因默认 `legacy` 攒不够失败统计而被 `R30` 进入条件死锁；同时存在 `legacy + scope_guard` 下 `session_open` 绕过参数护栏、`verification_status="verified"` 无生产置位入口两处契约断层。

处置：遵守 [AGENTS.md](../../AGENTS.md) §7.1 编号稳定原则（不重编 R01–R30），对 `R16–R24` 及 `R30` 执行去重瘦身与波次重排，新增聚焦高杠杆条目 **[R31](../items/R31.md)**（`session_open` 参数级护栏对齐）与 **[R32](../items/R32.md)**（现代高频工具解析扩编与长程上下文事实锚定）。

## 2. 重复建设与效能瓶颈逐项处置

### 2.1 去重与瘦身（O1–O5）

- **O1 四套结果消费面与三套查库逻辑重叠（R15-C / R17 / R18-B / R24-B）+ `verified` 状态悬空**
  - 事实：[tasks.py](../../src/foam/tasks.py) `load_task_result_ro`（`LIMIT 100`、口令固定 `***`）、[replay.py](../../src/foam/replay.py) `build_report`（可写连接分页）与拟建 `R17` 各自查库；`TaskResultScreen`（R15-C）、拟建 `FindingsScreen`（R17）、拟建结项摘要视图（R18-B）与本地 HTTP Viewer（R24-B）重叠；且全仓无路径可置 `verification_status="verified"`，导致 `/status` 恒显 `verified=0`。
  - 处置：在 [R17](../items/R17.md) 抽出单一只读成果查询与脱敏服务（基于 `open_index_ro` + 跨 500 稳定分页 + `_relocate` + `mask_secret`），反向替换 `tasks.py:load_task_result_ro` 的 `LIMIT 100` 查询；**不新建孤立 `FindingsScreen`**，原地升级 `TaskResultScreen` 为统一「成果与发现工作台」（供 `/tasks` 只读查看、运行期 `/findings`、`R18` 结项后跳转共用）；在持写锁的活动会话提供受控 operator 确认标记（记入审计链，严格保持只读浏览零写入）以闭环 `verified` 状态。[R18](../items/R18.md) 砍掉重复摘要生成，瘦身为 S/M 级（仅做 `AgentLoop.finish` + `/finish` + 终态跳转统一成果屏）。[R24](../items/R24.md) 锁定为单文件零依赖静态 HTML 导出（`R24-A/C`），将本地 HTTP Viewer（`R24-B`）移入暂缓。

- **O2 运行期模型切换与探针已落地 vs R21 旧假设**
  - 事实：`/model <id>`、`/model @<profile>`（含 `KIND_MODEL_CHANGED` 审计与旧后端清理）、`probe_connection()`、R13 `doctor` 与 R12 流截断/预算计入均已在 `main` 交付。
  - 处置：[R21](../items/R21.md) 补齐实施前复核；聚焦 `ClaudeBackend` Extended Thinking（`thinking_delta → ReasoningDelta`）对齐、部分流断线零重复工具回归、真实多模型 live 支持矩阵，并将 failover 收敛为 CLI/headless 显式预授权 `--fallback-profile`（仅限可重试网络/429/5xx 耗尽，TUI 直接复用既有 `/model @profile`）。

- **O3 R20-C 与 R09 / R15 / R16-B 重叠**
  - 事实：`R20-AC04`（重启找回成果）已由 `R15` + `R17` 覆盖；证据不可读诊断已由 `R09` / `R17` 覆盖；异常态保全提示已由 `R16-B` `format_failure_recovery_notice` 交付。
  - 处置：[R20](../items/R20.md) 的 `R20-C` 收窄为专攻 `ENOSPC` 磁盘满/单条超大输出/文件不可读故障注入韧性（`AC05`）与 `10,000` 事件最终回归对比（`AC06`），`AC04` 引用 `R15/R17` 证据联验核销。

- **O4 人工可用性与真实终端 IME 验收拆成 4 道串行阻塞门**
  - 事实：`R16-C`、`R17-C`、`R19-C` 与 `v0.3.0` 发布门槛分别要求招募 3 位非开发者或真机中文 IME 验收，逐条阻塞代码分片关闭。
  - 处置：`R16`、`R17`、`R19` 的代码与 Textual `pilot` 自动化验收各自独立合入，将真人理解度、100 条发现人工查找计时与真实终端中文 IME 矩阵统一收口至 **[v0.3.0](../releases/v0.3.0.md) 发布前单次集中实机与试用总验收门**，一次走查回填三处人工证据。

- **O5 R23 工具盘点过度工程化 + R22 环境前提过时**
  - 事实：`scan_tools()` 全量探测仅数十毫秒；`R29-B` 已于 2026-11-23 恢复并验证真 Kali Rolling 2025.3。
  - 处置：[R23](../items/R23.md) 瘦身为 S 级（仅保留 `R23-A`：区分可执行文件存在与仅 `dpkg` 包存在，同步扩展 `foam doctor` `tools.inventory`；取消/暂缓 `R23-B` 磁盘指纹缓存与 `R23-C` 批量 `--version` 子进程执行）。[R22](../items/R22.md) 更新真 Kali 可用事实。

### 2.2 面向 `1+1 ≫ 2` 的战力补强与波次重排（S1–S4）

- **S1 新增 [R31](../items/R31.md)（S 级）：`session_open` 参数级 scope 护栏对齐**
  - 闭合 `legacy + scope_guard` 下 `session_open` 不过 `check_command` 的长期公开缺口。严格锁定交互零打扰边界：`target_only` 默认模式 100% 不介入；`scope_guard` 下**仅检 `session_open`、绝不检 `session_send`**（防口令含引号/数字误杀及防明文入审计链）；拒绝仅记单条 `session_op(outcome="denied")` 并复用既有 `⊘ 护栏拒绝` 卡片，不双写 `exec_request`。
- **S2 前移 [R22](../items/R22.md) 实弹闭环至 v0.4.0 首位（与 R31 同批先行）**
  - 在 v0.3.0 收口后立即在真 Kali 运行 Juice Shop + MS2 + SQLMap 交互向导 + 现代多工具场景，重建真实模型作战反馈环，为 `R21` 多模型对比、`R32` 解析扩编与 `R30` 提供真实数据。
- **S3 新增 [R32](../items/R32.md)（M 级）：现代高频工具解析扩编与长程上下文事实锚定**
  - 扩充 `ffuf`、`nuclei`、`netexec/crackmapexec` 结构化解析（保持未命中走通用路径），并在 `loop.py` 上下文压缩时注入有界（`≤1.5 KiB`、口令掩码）的 `index.sqlite` 已发现事实摘要，解决 30+ 轮深水区渗透的“压缩失忆”与重复扫描。
- **S4 解冻 [R30](../items/R30.md) 高收益低风险子集（`R30-A/B` 纳入 v0.4.0，`R30-C` 保持暂缓）**
  - 破除“无使用故无失败统计”的死锁：将 **单端口受控源 IP 入站回连白名单（`R30-A`，支撑 reverse shell / staging）** 与 **冻结期显式域名→IP 解析绑定确认（`R30-B`）** 纳入 v0.4.0（排在 `R22` 之后），使 `protected` 能覆盖主流靶机与实战利用链；高风险 `CAP_NET_RAW`（`R30-C`）继续保持暂缓。

## 3. 优化后的执行序列

- **v0.3.0 剩余序列（极速收口）**：
  `R18（瘦身 /finish 正常结项） → R17（合并升级 TaskResultScreen 统一成果与发现工作台 + operator verified 闭环） → R19-A/B（Ctrl+J 多行粘贴保护 + 全键盘与 80/110/160 列） → R20-B/C（上翻防强拉滚底 + ENOSPC 韧性 + 万级基准复核） → v0.3.0 集中真机 IME / 3 人试用总验收门（统一核销 R16-C / R17-C / R19-C 人工项）`
- **v0.4.0 序列（实战驱动战力倍增）**：
  `R31（session_open 护栏对齐） → R22（真 Kali 可复现靶场与实弹基线） → R21（Claude 思考流 + 多模型实弹矩阵 + --fallback-profile） ∥ R23-A（工具可执行性分层） → R32（现代工具解析 + 压缩事实锚定） → R30-A/B（protected 受控反弹回连与冻结期域名绑定）`
- **v0.4.x 按需可选**：`R24-A/C`（单文件零依赖脱敏 HTML 报告导出）。
- **保持暂缓**：`R25`、`R26`、`R27`、`R30-C`（raw socket capability），以及已裁剪子片 `R23-B/C`、`R24-B`。

## 4. 裁定记录

- 2026-11-30：用户审阅重复建设评估、`1+1 ≫ 2` 效能分析及 `R31` 护栏交互零打扰边界说明后，明确指示按该方案优化并对齐仓库文档。各代码条目/分片具体实施仍按 [AGENTS.md](../../AGENTS.md) §7 逐步推进与验证。
