# AGENTS.md —— Foam 仓库开发契约

> 任何 agent 接手本仓库前先读本文件，再读 [docs/HANDOVER.md](docs/HANDOVER.md)（滚动精简维护 ≤120 行；历史归档见 [docs/archive/HANDOVER-2026-history.md](docs/archive/HANDOVER-2026-history.md)）。
> 本文件只锁定**定位、硬红线、工程底线与轻量交付契约**，不对前沿模型的实现细节做过度微管理。

## 1. 项目定位与命名

- 正式名称 **Foam**，包名 `foam`，命令 `foam` / `fm`，环境变量 `FOAM_*`，`__app_name__ = "Foam"`。
- 核心目标：以轻量 harness 将 **现代 Web/API 实战原语 + 企业内网/Kali 高壁垒工具 + LLM** 有机结合，做到 `1 + 1 ≫ 2`：
  - LLM 可经自由 bash 调用本机任意工具；专用解析器与目录地图是增强而非门槛，**绝不内置固定攻击 playbook**；
  - 核心护城河：持久 PTY 交互会话、受控隔离与硬护栏、独立 PoC 复验与证据闭环、全程哈希链审计可回放、异步多代理协作与共享看板。

## 2. 安全与合规红线（不可协商）

1. **授权与护栏底线**：仅服务明确授权目标；绝不得为让测试或演示通过而削弱 `scope`、`protected` 内核隔离或 `foam verify` 篡改/未登记产物校验。
2. **双运行模式契约**：
   - 默认以 `legacy` + Target + Instruction 模式启动（`foam`/`fm` 直进全屏 TUI，`-n/--non-interactive` 切 headless），声明目标写入上下文与审计，默认不做参数级硬拦截；
   - 显式传入 `--scope`/`--scope-text`、TUI `/scope`、恢复已冻结 scope 的 engagement、或 `--protected`/`--execution-mode protected` 时，一律按 fail-closed 启用硬护栏与网络隔离（`protected` 绝不静默回退 `legacy`）。
3. **硬反自证门**：LLM 与解析器路径永久禁止将漏洞/凭据直接标为 `verified`；仅允许人工 `/verify-finding`（`source="operator"`）与脱离模型上下文的确定性 PoC 复验器（`source="harness_poc_verifier"`）升级状态。
4. **密钥与运行产物红线**：
   - 密钥只走环境变量（`FOAM_LLM_API_KEY` 等）；任何代码、日志、文档、测试不得出现真实密钥、口令明文或原始高敏 loot；
   - 测试 fixture 仅使用明显合成值（`192.0.2.x`、`example.com`、`TESTONLY`）；
   - `engagements/` 运行时产物与根目录未跟踪的 `kimi-debug-session_-20261104-034209.zip` 永久排除在所有 `git add` 之外。

## 3. 工程与代码纪律

- **技术栈**：Python ≥ 3.12、`asyncio`、标准库优先、核心包零重依赖（Playwright 等重能力须为可选插件，新增核心依赖须说明理由）。
- **风格与命名**：注释/文档用中文，代码标识符用英文；通过 `.venv/bin/ruff check .` 即可，**不要运行 `ruff format`**（避免污染存量文件）；裸 python 脚本须显式 `PYTHONPATH=src`（macOS `.venv` 隐藏 `.pth` 陷阱）。
- **测试纪律**：优先红→绿 TDD；高风险防线（护栏、隔离、反自证、迁移、转义脱敏）须配失败对照突变自检；合入代码前在沙盒外跑齐完整 `.venv/bin/python -m pytest -q`、`.venv/bin/ruff check .`、`git diff --check`。
- **事实诚实**：需要真实 Linux/Kali 内核、真实 LLM 或真机工具验证的项，绝不以离线 mock 冒充通过；未验证项公开标为未验证。

## 4. 版本与 R 条目轻量协作契约

> 历史 WP 制（原 §2/§3）已退役，历史文档冻结留档于 `docs/work-packages/`、`docs/dev-logs/`、`docs/wp-ledger.md`；原 §7 制度收拢精简如下。

- **事实源分工**：版本清单（`docs/releases/vX.Y.Z.md`）管目标与发布门槛；R 文档（`docs/items/RNN.md`，新需求自 R33 递增，大条目按需拆 `RNN-A`/`RNN-B`）管契约、风险、AC 与最终真实证据；[docs/HANDOVER.md](docs/HANDOVER.md) 仅作精简滚动入口（≤120 行）。**R 文档保持精炼，只记契约、关键取舍与最终验证摘要，不写冗长过程流水账。**
- **推进与授权**：默认一次推进一个 R 或独立分片，写代码前核对最新源码与规格 AC；改变授权语义、扩大既定范围、花真实外部 LLM 预算或执行正式发版/tag 时，先获用户确认。
- **提交与发布**：直接 `main` 提交并推送（除非用户要求仅本地修改），格式 `R33: <短标题>` / `R34-A: <短标题>` / `docs: <短标题>`；纯文档改动检查链接、格式与 `git diff --check` 即可，不重跑无意义测试；**已发布历史 tag（`v0.1.0`–`v0.4.0`）与 GitHub Release 永不回改**。
