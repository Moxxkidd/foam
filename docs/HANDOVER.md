# HANDOVER —— 当前活跃交接入口

> **滚动维护规则（2026-12-30 生效）**：本文件保持 **≤120 行**，每次里程碑完成后直接更新本页「当前状态 / 下一步」，不再无限追加历史日记。
> 2026-08 至 2026-12 全量历史交接已完整留档于 [docs/archive/HANDOVER-2026-history.md](archive/HANDOVER-2026-history.md)。

## 当前基线（2026-12-30）

- **已发布基线**：`origin/main` 已正式发布 **`v0.4.1`**（annotated tag `v0.4.1` → `0f899f6`，GitHub Release `latest`），包含 `v0.4.0` 后 6 项真 Kali 修复（`43a6f71`）、[R33](items/R33.md)（`9933b37`，真 Kali 2 场 `juice-shop` 复验 `foam verify` 2/2 `pass`、`r33-live-2` 补齐 9 件 `loot`）与 `test_status_projection.py` CI 竞态修复。
- **发布门禁（`0f899f6`）**：本机 `.venv/bin/python -m pytest -q` = `1232 passed, 48 skipped`、`.venv/bin/ruff check .` 与 `git diff --check` 全绿；GitHub Actions CI run `52712646235`（attempt 2）5/5 job 全绿。
- **已发布不可变 tag**：`v0.1.0`、`v0.2.0`、`v0.3.0`、`v0.4.0`、`v0.4.1`（GitHub Release `latest`）——**永不修改已发布 tag**。
- **开发进度**：Wave 1 全部合入 `origin/main`（[R39](items/R39.md) `4a9fc37`、[R34](items/R34.md) `a1b1b5f`/`68fcf1d`、[R35](items/R35.md) `0283760`/`9ff15f4`）；Wave 2A [R36](items/R36.md)（`2604901`/`c286815`）与 Wave 2B [R37](items/R37.md)（`R37-A` `b2f3800` 纯 Python HTTP 证据代理与 3xx/云元数据防线；`R37-B` `0c9116b` 可选 Playwright 无头浏览/截图与进程组收割；`R37-C` `737c7c4` 含等价负对照的确定性独立 PoC 复验器）均已合入 `origin/main`；最新无 Playwright 干净 venv 全量门禁 `1352 passed, 48 skipped, 1 warning`、`ruff check .` 与 `git diff --check` 全绿（R36-AC04、R37-AC04 真 Kali 实测及 R39 Linux 桌面/SSH 主题跟随尚未实测）。

## 活跃版本与轮次排期

总蓝图：[docs/roadmap/2026-12-30-v0.5.0-architecture.md](roadmap/2026-12-30-v0.5.0-architecture.md)

1. **Wave 0 · [v0.4.1](releases/v0.4.1.md)**：已完成并正式发布（`0f899f6` / `v0.4.1`）。
2. **Wave 1 · [v0.5.0](releases/v0.5.0.md)**：**已完成**——[R34](items/R34.md)（SQLite v5 + `foam.event.v1` 4 级事件总线）、[R35](items/R35.md)（Top 25 分层工具目录 + 目标意图解析与结项门）与 [R39](items/R39.md)（明暗双主题底座）均已入 `origin/main`，可供 Wave 2 直接复用。
3. **Wave 2 · [v0.5.0](releases/v0.5.0.md)**（进行中）：[R36](items/R36.md)（`2604901` / `c286815`）与 [R37](items/R37.md)（`b2f3800` / `0c9116b` / `737c7c4`）已合入 `origin/main`；**当前下一步入口**：[R38](items/R38.md)（TUI 渐进式多视图，为 `v0.6.0` GUI 零重写复用事件流）。
4. **Wave 3 · [v0.5.0](releases/v0.5.0.md)**：[R24](items/R24.md)（同源只读单文件静态 HTML + 增强 Markdown 专业报告）与全量/真 Kali 发布验收。

R38 新视图沿用 [theme.py](../src/foam/tui/theme.py) 和 [styles.tcss](../src/foam/tui/styles.tcss) 的语义色。Rich 文本用 `palette()` 或 `themed_text()`，热切时重绘已有内容，保留文字标记。频繁挂卸的组件在卸载时退订 `theme_changed_signal`。

## 真实 Kali 测试环境（按需使用，操作前核验）

- **连接**：`ssh doma@192.168.13.134`（免密；`Kali Rolling 2025.3` / `6.12.38+kali-arm64` / `Python 3.13.7` / `Docker 28.5.2`；`doma` 在 `docker` 组，`legacy` 与 Docker 靶场无需 `sudo`）。
- **LLM 运行态**：`~/.zshenv`（`0600`）已配 DeepSeek（`https://api.deepseek.com/v1` / `deepseek-flash`，**严禁打印或提交 key**）；发实弹前先向用户确认预算。
- **保留与隔离资产**：同步代码只用 `git -C ~/foam-dev pull --ff-only origin main`（保留 `scopes/htb-*.scope`）；不动常驻无关容器（如 `sca-*` 与常驻 `juice-shop`）；`/opt/foam`（root `protected` venv）仍为 `0.3.0`，升级前须先征得用户授权；未装 `nuclei`（未经授权不自动安装）。
- **已核验隔离靶场本地真实 `RepoDigest`**：
  - `bkimminich/juice-shop:latest`（`arm64`）：`sha256:73c53fbf442e8337b3ea3d98c7e8550308854701ebdfce4cc39768f36b75430e`
  - `tleemcjr/metasploitable2:latest`（`amd64`，必带 `-dit`）：`sha256:e559450b37dccc1909eafa2df5b20bb052e1bd801246f4539a3ef183d5f7288a`

## 当前公开未验证边界

- `R22`：`sqlmap-wizard` / `metasploitable2` / `modern-multitool` 真 Kali 实弹、`protected` 实弹、裸 CLI 同口径对照与多后端横向 live 对照（`R21` 当前仅 `deepseek-flash` 完成 live smoke）；`juice-shop` 2026-12-30 R33 复验已达成 `foam verify` 2/2 `pass` 与 `loot=9`，但 15 轮样本中 `vulns=0` 仍待长轮次实测。
- `R32`：`nuclei` 真 Kali 实采与 `R32-B` 长程压缩实弹 token 节省效果（前 3 场 `juice-shop` 峰值 24k–34k < 120k 未触发压缩）。
- `R36`：真 Kali `FOAM_INTEGRATION=1` `protected` 多子代理共享 `NetworkBoundary` 换代与零残留实测（AC04）及真实 LLM 并发实弹尚未执行。
- `R37`：真 Kali 隔离网 `juice-shop` HTTP 代理留证、PoC 复验器自动升 `verified` 及真实已安装 Playwright Chromium 浏览器实测（AC04）尚未执行。
- `v0.3.0` 延续：≥3 名非开发者实测、多终端桌面 IME 矩阵与窄屏 `TaskResultScreen` UX（将在 R38 收口）。

## 高频真实技术暗坑 Top 10（其余细节见历史归档）

1. **macOS `.venv` 隐藏 `.pth` 失效**：裸跑 `.venv/bin/python` 脚本须带 `PYTHONPATH=src`（pytest 已由 `pyproject.toml` 自动配置）。
2. **`ruff` 纪律**：只跑 `.venv/bin/ruff check .`，**禁止 `ruff format`**；`# noqa: Sxxx` 后不能跟括号理由（理由写上方独立行），S603/S607 须挂在各自诊断锚定行。
3. **根目录未跟踪包**：`kimi-debug-session_-20261104-034209.zip` 永久排除在所有 `git add` 之外。
4. **Textual 保留属性与死锁**：禁覆盖 `Widget.name` / `MessagePump._running` / `Widget._render()`；不在被切下屏幕自己的消息处理里 `await switch_screen()`（走 `app.run_worker`）；安全快捷键须 `priority=True`。
5. **TUI 测试竞态**：不要对瞬时状态值 `"idle"` 直接 `wait_for`（初始状态就叫 `"idle"`），应等迁移序列或业务守卫；测试卡片子部件用渲染就绪等待。
6. **PTY 三坑**：子进程除 `setsid` 外须 `ioctl(0, TIOCSCTTY)`；Linux EOF 报 `EIO`、macOS 报空读，均按 EOF 处理；区分被杀与自然退出靠 `closing` 标志；`msfconsole` 提示符兼容 `msf[56]?`。
7. **护栏测试词元边界**：`shlex` 下引号包裹的 `"recon 127.0.0.1"` 为单 token，测护栏目标须裸写；`urlsplit().port` 惰性抛 `ValueError` 须包在属性访问处。
8. **Docker 与 Shell**：CMD 以交互 shell 收尾的镜像（如 `metasploitable2`）必须 `-dit`；docker 探针必须有超时上界；zsh 管道看 `$pipestatus`、赋值中 `:` 后 `~` 会本地展开。
9. **macOS `openrsync` 危险**：缺省目标=当前目录，配合 `--delete` 会误删；远端路径写绝对路径且永远先 `-n` 演习。
10. **远端 `~/.zshenv`**：非交互 SSH 仅加载 `~/.zshenv`，改写须原子单行无折行（折行 `export ` 会泄漏全量环境变量），验证只计数不打印密钥值。
