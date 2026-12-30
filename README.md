# Foam

Kali 原生的 LLM 渗透测试 harness:让大模型直接使用 Kali 的完整工具链,
在明确授权的范围内自主完成渗透测试任务。

模型自行规划攻击路径、选择并驱动工具、处理输出、管理交互会话;
人只需定义授权范围(scope)与目标。类比:Claude Code 之于软件工程,
Foam 之于授权安全测试。

## 实弹验证

以下运行均为 `foam run` 一次启动到底,全程无人工干预,模型未被告知
应使用何种工具:

| 靶场 | 攻击链(模型自主决策) | 轮次 / 耗时 / token | 结果 |
|---|---|---|---|
| Juice Shop(容器) | nmap → ffuf → 登录 SQLi 绕过 → UNION 注入 | 18 轮 / 5m57s / 318k+13k | Users 表 23 行 dump |
| Metasploitable2(docker) | nmap → 自选 UnrealIRCd 后门 → msfconsole 持久 PTY 交互 | 29 轮 / 6m34s / 290k+5k | uid=0 root shell |
| HTB Starting Point Meow(外网) | nmap → 探测挂起后自主切换 PTY 驱动 telnet → root 空密码 | 15 轮 / 8m53s / 102k+2.4k | root flag |

每场 engagement 的审计链均可通过 `foam replay` 逐条重放校验。
汇总战绩表与证据说明:**docs/track-record.md**;未达标项与已知缺陷
如实记录在 **docs/known-issues.md**。

## 核心能力

- **自由 bash + 智能输出层**:LLM 通过 bash 使用 Kali 任意已装工具,
  无需逐工具适配;输出全量落盘并记录 sha256,模型视图为 head+tail
  截断(100MB 级输出下内存占用有界,实测 < 1MB)。
- **持久 PTY 会话**:msfconsole / ssh / sqlmap 等交互式工具的一等
  支持;内置提示识别(password 提示、Y/n 确认、`msf >` 等),命中即
  向模型返回结构化「等待输入」事件。
- **解析增强 + 状态索引 + 压缩事实锚点**:nmap / sqlmap / gobuster /
  nikto / hydra / whatweb 与现代高频工具 ffuf / nuclei / netexec
  (`nxc` / `crackmapexec`) 输出自动解析为原子事实,写入 SQLite 索引
  (hosts / ports / creds / vulns / loot);未识别的工具回退通用路径,不
  影响执行。长程会话触发两阶段上下文压缩时自动生成 `≤1.5 KiB` 免压缩
  结构化事实锚点(口令始终经 `mask_secret` 掩码)。
- **scope 护栏**:启用 `scope_guard` 后,每条 `run_command` 与 `session_open`
  启动命令先经授权范围参数级校验,越界拒绝并向模型返回可行动的纠正说明;
  放行与拒绝全程留痕。
- **哈希链审计**:append-only JSONL,语义字段级防篡改;`replay`
  先校验后只读重放,链断即拒。
- **证据清单与只读核验**:run 终态自动生成 manifest 与结项页;`verify`
  分别核验审计链、产物 hash、证据引用和覆盖状态,不改被检查数据。

**边界**:在 `scope_guard` 模式下仅 `run_command` 与 `session_open` 启动命令
经过参数级 scope 检查,会话内后续 `session_send` 交互输入不作参数级校验(防含
引号或数字串口令误杀并守住零明文审计红线),会话内出站仍需 `protected` 网络层
强制;审计可见不等于授权隔离。默认 `target_only` 模式下命令行与 PTY 均不施加
参数级越界拦截。`protected` 网络边界仅支持以 root 启动的 Linux,支持 CIDR、经操作员显式确认的精确主机名/URL host 固定 IP 绑定(`--pin-host` 或交互确认,固化至 per-run netns `/etc/hosts` 保留原 `Host` 头,运行期 DNS 漂移不自动扩权;通配域 `*.example.com` 仍严格拒绝)与显式授权的受控源 IP 入站 TCP 回连端口(`--allow-callback-port`,仅 `1024–65535`,仅放行当前授权 CIDR/固定 IP 源地址),仍不支持 raw socket/AF_PACKET(`R30-C` 暂缓);创建、恢复或换代失败会停止,不静默回退 legacy。真实 Kali(Kali Rolling 2025.3 / `6.12.38+kali-arm64` / Python 3.13.7)受支持安装与前置诊断已完成 R29-B 验收;`scope_guard` 下的 `session_open` 参数级护栏(R31)与 `R30-A/B` 受控入站回连/固定 IP 绑定已于 2026-12-28 在真实 Kali 内核完成独立端点正负流量实证并随 v0.4.0 交付。本地哈希链也未外部锚定,不能证明未截尾或整体重写。

## 法律与边界

Foam 仅用于你拥有**明确书面授权**的安全测试、教学与靶场演练。
scope 护栏用于防止误伤,不构成对恶意使用的约束——目标选择与合规
责任由使用者承担。

## 快速开始

环境:Kali Linux(裸机或 VM),Python ≥ 3.12;运行时依赖仅
httpx / rich / textual(均在 Kali 官方源)。LLM 密钥只走环境变量。

```bash
git clone https://github.com/Moxxkidd/foam && cd foam
pipx install .          # pipx 仅用于 legacy;protected 见下文

# 1. 配置后端(openai_compat 万能适配;实弹使用 Kimi K3 系)
export FOAM_LLM_API_KEY=... FOAM_LLM_BASE_URL=... FOAM_LLM_MODEL=...

# 2. 直接输入 foam 进入全屏 TUI(默认 Target + Instruction 模式,对齐 Strix)
foam
foam -t 192.168.56.10 --instruction "重点测试 HTTP 服务与认证逻辑"
#    → 直接进入主对话区(顶部紧凑欢迎条 + 右侧目标/状态栏),首条输入即开跑
#    → 运行中随时 `/target` 设定或更新目标;需要代码级硬护栏时可按需使用 `/scope <描述>`

# 3. headless 非交互模式(`-n/--non-interactive` 或 `run`)
foam -n -t 192.168.56.10 --instruction "对目标主机侦察并汇总开放服务"
foam -n --target-list targets.txt --instruction-file task.txt

# 4. 回放、证据核验与报告
foam replay engagements/<id>
foam verify engagements/<id>          # 人读;--json 输出机读结果
foam report engagements/<id> --out report.md
# 分享视图只脱敏凭证节,其余章节仍须人工审阅:
foam report engagements/<id> --redact --out report-share.md
```

默认以 `legacy` + Target + Instruction 模式运行(不强制 `--execution-mode` 或
`scope` 硬拦截);显式传入 `--scope`/`--scope-text` 或在 TUI 执行 `/scope <描述>`
可按需启用参数级护栏(覆盖 `run_command` 与 `session_open` 启动命令,无网络强制,工具继承完整环境)。显式传入
`--protected` 或 `--execution-mode protected` 启用 Linux 网络隔离边界——当前仅支持
已以 root 启动 Foam 的 Linux,接受 CIDR 以及经操作员显式确认固定 IP 的精确主机名/URL host
(`--pin-host HOST=IP[,IP...]` 或交互 TTY/TUI 确认,非交互终端无 `--pin-host` 时
fail-closed 拒绝且绝不盲签实时 DNS;通配域 `*.example.com` 严格拒绝;URL 路径/端口仅在
参数级护栏生效,网络层按 `/32`/`/128` 放行;受控回连端口须显式传 `--allow-callback-port`;
以上 `R30-A/B` 扩展已于 2026-12-28 在真实 Kali 完成独立端点正负流量与热收窄/崩溃恢复实证);创建或换代失败会
停止执行,绝不自动回退 legacy。protected 的 `/scope` 换代会作废旧 job/PTY 并
终止其已有连接,同步覆写 netns `/etc/hosts` 并清除双向 conntrack,成功后才恢复新派发。

headless/CI 如需启用代码级 scope 护栏,仍可使用 `--scope` / `--scope-text`
(每行一条:CIDR / 主机名 / 通配域 / URL——URL 规则按规范化 origin(scheme/host/
有效端口)匹配,再按路径前缀收窄;畸形 URL 目标与畸形 URL 规则一律拒绝;
protected 拒绝其中的通配域与通配 URL,精确主机名/URL host 须经显式固定 IP 确认):

```bash
printf '192.168.56.0/24\n' > my.scope
foam run --scope my.scope \
  --objective "对 scope 内主机做侦察,汇总存活主机与开放服务"
# 或一句话声明(headless 非交互自动确认,编译结果上屏+落审计):
foam run --scope-text "仅限 192.168.56.0/24 网段" --objective "..."
```

全屏 TUI 也支持 `--scope my.scope` 或 `--scope-text`;Ctrl-C 触发 kill switch,
回收全部活动任务与会话。

## protected 安装

pipx 仅用于 legacy;用户目录中的解释器或 helper 源可被普通用户修改,
不满足 protected 的受信启动路径要求。protected 宿主机还须已安装
`iproute2` / `nftables` / `conntrack`(如 `sudo apt-get install -y conntrack`),
并预先开启 `net.ipv4.ip_forward=1` 与 `net.ipv6.conf.all.forwarding=1`
(Foam 拒绝在运行期修改全局 forwarding)。protected 的受支持安装约定是由 root
在 `/opt/foam` 创建 venv 并安装发布 wheel,不要用 pipx、`sudo pip` 直接写系统
Python 或源码目录代替:

```bash
sudo python3 -m venv /opt/foam
sudo /opt/foam/bin/pip install /path/to/foam-0.4.1-py3-none-any.whl
```

`/opt`、`/opt/foam`、venv 解释器的解析路径以及安装后的 helper 源路径必须
逐级 root 所有且非组/他人可写;Foam 启动 helper 前仍会逐项检查,不信任
文档或目录名本身。禁止用 `sudo -E`、`--break-system-packages`、chmod/chown
或其他放宽权限的办法绕过拒绝。

启动时只用 sudo 白名单传递四个变量,不把整个调用者环境带入 root 控制面:

```bash
export FOAM_LLM_API_KEY=... FOAM_LLM_BASE_URL=... FOAM_LLM_MODEL=...
sudo --preserve-env=FOAM_LLM_API_KEY,FOAM_ANTHROPIC_API_KEY,FOAM_LLM_MODEL,FOAM_LLM_BASE_URL \
  /opt/foam/bin/foam tui --execution-mode protected
```

这些密钥只进入 Foam 控制面;R11 的工具最小环境保证不把它们传给工具进程。
protected 产生的 engagement 保持 root 所有、0700,不 chown 给调用用户,
以免 root 后续 tmp+rename 写入引入符号链接/TOCTOU 提权面。读取报告与只读
核验也使用同一安装路径经 sudo 执行:

```bash
sudo /opt/foam/bin/foam report engagements/<id> --out report.md
sudo /opt/foam/bin/foam verify engagements/<id>
```

`.env` 的查找位置是当前工作目录的 `.env`,不是 `HOME` 或 `/opt/foam`;
它在 Foam 启动后只读注入缺省环境变量,不覆盖已有同名变量。真实 Kali(Kali
Rolling 2025.3)默认 `sudo` 配置下 `HOME` 会重置为 `/root`,此时 profile 读取
`/root/.foam/config.json`,而非调用用户的 `~/.foam/config.json`(若 `sudoers`
显式保留 `HOME` 则行为随之改变);上述示例不依赖 profile,不要预设 sudo 后仍能
读到调用用户的配置。

`doctor` 已有 R13-B 只读诊断与 protected/无权限处置,`status` 已接入 R13-C
心跳活性与运行结局;当安装路径不可信、缺少 `conntrack` 或未预置 forwarding 时,
`doctor`、`run`/`resume` 与 TUI 均拒绝回退 legacy 并给出上述处置说明。此外若
宿主机同时运行 Docker 并把 `ip filter FORWARD` 设为 `policy drop`,宿主机管理员
须自行在宿主机防火墙(如 `DOCKER-USER`)显式放行授权目标转发,Foam 不修改宿主机
全局防火墙。`main` 分支已于 2026-11-23 在真实 Kali(Kali Rolling 2025.3 /
`6.12.38+kali-arm64` / Python 3.13.7)完成 R29-B AC01–AC04 实测验收;此前已发布
的 `v0.2.0` tag 保持不动,仅含 R29-A 文档与诊断约定。

## v0.4.0 已知边界

- `--workdir DIR` 统一为精确 engagement 目录,传入父目录须使用 `--workdir-parent PARENT_DIR`;对既有子任务父目录或 `engagements` 目录传 `--workdir` 将以退出码 `2` 拒绝并打印迁移提示。
- 默认 `legacy` / `target_only` 模式下命令行与 PTY 不施加参数级越界拦截;启用 `scope_guard` 后 `run_command` 与 `session_open` 启动命令经过参数级校验,但 `session_send` 刻意不走参数级校验(防口令误杀并守住零明文审计红线),会话内后续交互仍依赖 Linux `protected` 网络层强制。
- `protected` 现支持 CIDR、受控源 IP 入站 TCP 回连端口(`--allow-callback-port`,仅 `1024–65535`,单 run 上限 16 端口)及冻结期精确主机名/URL host 固定 IP 确认绑定(`--pin-host` 或交互确认),但仍不支持通配域(`*.example.com`)与 raw socket/AF_PACKET(`R30-C` 暂缓)。
- CLI/headless 预授权 `--fallback-profile` 单次 run 至多单跳切换一次,仅对 `NetworkError`/`RateLimitError`/`ServerError` 重试耗尽生效(绝不对 `AuthError`/`ModerationError`/`InvalidRequestError`/`IncompleteResponseError` 乱切),TUI 入口拒收并沿用 `/model @<profile>`;支持矩阵([docs/backend-support-matrix.md](docs/backend-support-matrix.md))中全部 5 组后端当前版本 live 状态因未提供真实 API 密钥公开标为**未验证**(仅离线协议/部分流/思考流契约通过)。
- 工具盘点(R23-A)已完成真 Kali 实机复核,区分 `executable_present`/`package_only`/`missing`/`unknown` 且零缓存/零目录工具子进程(`R23-B/C` 暂缓),但 `X_OK` 不证明运行期动态库依赖完整;R22 真 Kali 实弹/多后端 live 对照与 R32 真 Kali 实机工具样本及长程 token 节省效果公开标为**未验证**。
- TUI 成果工作台与 `state_query` 默认经 `mask_secret` 脱敏凭证,而 `foam report` 默认导出全值凭证(需分享请显式传 `--redact`)。
- TUI 成果工作台(`TaskResultScreen`)在较窄终端面板(约 65–80 列)下,左列发现条目会截断末段 IP 与标题、筛选/翻页快捷键提示被裁,且按 `e` 预览区位于详情折叠区下方(需向下滚动查看),已记入边界待后续优化;VS Code 集成终端可使用 `/exit` 或 `Ctrl+D` 退出(规避 `Ctrl+Q` 冲突)。
- 已完成 1 人在 VS Code 集成终端 SSH 连 Kali 2025.3 下的成果工作台、中文输入法与退出自测;**≥3 位非开发者集中试用与多终端/本地 Linux 桌面原生 IME(fcitx5/ibus)矩阵经裁定公开标为未验证并延期**。
- 旧版本(v0.1.x 及更早)TUI 不持单写者锁,不能与新版并发写入同一目录;不得手删 `engagement.lock`。macOS 进程身份使用秒级启动时间,同秒 PID reuse 仍可能误认。SQLite `SCHEMA_VERSION` 维持 `4`,无破坏性表结构迁移。

## 配置持久化

后端、模型与 base-url 可存为命名 profile,免去每次重给;存于
`~/.foam/config.json`(写入后权限 0600,与 TUI 呼号同文件、互不影响)。
CLI 主入口与 `run` / `resume` / `tui` 均支持 `--profile` 与 `--save-profile`;
`protected` 境界仍需显式指定,不写入 profile:

```bash
# 本次装配成功后存为 profile,并记为默认(之后不带参数即沿用)
foam -t 192.168.56.10 --save-profile k3

# 显式选用某个 profile
foam -n -t 192.168.56.10 --profile k3
```

profile 生效时启动行打印 `[config] profile 'k3':backend=… model=…`
以便核对。解析优先级:CLI 参数 > 环境变量(`FOAM_LLM_MODEL` /
`FOAM_LLM_BASE_URL`;`--backend` 无环境变量通道)> profile
(`--profile` 指定,否则默认 profile)> 内置默认。

当前目录的 `.env` 会在启动时注入环境变量(不覆盖已存在的同名变量);
注入成功时打印 `[config] .env 注入 N 个变量:…`,只列键名、绝不
打印值。**API key 仍只走环境变量**:foam 读 `.env` 但永不写它;
profile 白名单只存 backend / model / base_url 三项,任何
key/token/secret 字样的键一律剔除、不落盘。

## 命令速览

| 命令 | 作用 |
|---|---|
| `foam` / `foam -t <target>` | 直接进入全屏 TUI(默认 Target + Instruction 模式,支持 `--instruction`、`/target`、可选 `/scope`) |
| `foam -n -t <target>` | headless 非交互执行(等价 `foam run -t <target>`) |
| `foam run` | headless 执行目标/objective(`--target`、`--instruction`、可选 `--scope`/`--scope-text`) |
| `foam tui` | 全屏 TUI 子命令(与直接运行 `foam` 等价) |
| `foam resume <dir>` | 审计链校验 + objective/scope/targets 对账后从现场继续 |
| `foam replay <dir>` | 哈希链校验 + 只读重放审计时间线 |
| `foam verify <dir>` | 只读核验证据;0=pass,1=fail,2=使用错误,3=unknown/pending |
| `foam doctor` | R13-B 只读诊断配置/后端/工具/workdir/protected;默认零网络,`--online` 仅 DNS/TCP/TLS |
| `foam status <dir>` | 只读显示运行结局与心跳活性(alive/stale/gone/unknown/none)、最近活动与 manifest/索引 |
| `foam report <dir>` | 生成中文 markdown 报告;默认凭证全值,`--redact` 仅脱敏凭证节 |

`fm` 为等价短别名。engagement 运行时产物(原始输出 / loot / 索引库)
不入库(`.gitignore` 拦截)。

## 文档

- 当前发布、迁移/回退与发布证据:`docs/releases/v0.4.1.md`(前版 `docs/releases/v0.4.0.md`)
- 后端支持矩阵(区分离线/live/未验证):`docs/backend-support-matrix.md`
- R 条目规格与逐条验收:`docs/items/README.md`
- 战绩表与证据说明:`docs/track-record.md`
- 实弹报告:`docs/e2e/scenario1-report.md`、`docs/demo/scenario2-report.md`、
  `docs/demo/htb-meow-20260908/`
- 已知问题:`docs/known-issues.md`
- 交接文档(含已知陷阱与里程碑记录):`docs/HANDOVER.md`
- 历史 WP 规格与核销:`docs/work-packages/`、`docs/spec-verification.md`

## 项目状态

**[v0.4.1 已发布](https://github.com/Moxxkidd/foam/releases/tag/v0.4.1)**
(2026-12-30):在 `v0.4.0` 基础上收口真 Kali 实测根修的 6 项缺陷(`ffuf`/`nxc`/
`whatweb` 解析与 ANSI 脱污染、`--max-wall-time` 在途看门狗与 `expand_budget`
重排、`parse.py` 前置 `cd` 剥离与 `-oX`/`-o` 回退、`DEFAULT_OPENAI_MODEL`
切至 `deepseek-flash`)并交付 **R33**(受控 `scratch/main/` 临时工作区与
`FOAM_SCRATCH_DIR`、`protected` 零宿主机路径暴露、预算软收尾证据/`loot` 单次
有界提醒,且 `foam verify` 对 `outputs/`/`loot/` 零放宽);真 Kali 隔离网
`juice-shop` 2 场实弹复验 `foam verify` 2/2 `pass`(零 `files=unknown`,
`r33-live-2` 补齐 9 件 `loot` 登记)。详细验收记录、资产校验与公开边界见
`docs/releases/v0.4.1.md` 与 `docs/track-record.md`。

**[v0.4.0 已发布](https://github.com/Moxxkidd/foam/releases/tag/v0.4.0)**
(2026-12-29):涵盖 `scope_guard` 下 `session_open` 参数级护栏对齐(R31)、
`protected` 受控源 IP 入站 TCP 回连白名单与冻结期精确主机名/URL host 固定 IP
绑定(R30-A/B,已于真实 Kali 6.12.38+kali-arm64 完成独立端点正负流量实证并根修
`tool-work` `0711`、`nsenter --wdns` 与入站 DNAT `conntrack -r` 三项内核缺陷)、
`ffuf`/`nuclei`/`netexec` 现代解析扩编与 `≤1.5 KiB` 压缩事实锚点(R32)、
Claude 思考流/部分流契约/支持矩阵与 CLI 预授权 `--fallback-profile`(R21)、
工具盘点可执行性分层(R23-A,真 Kali 实机复核通过)及可复现受控靶场与独立产物
评测底座(R22)。annotated tag 指向 `f635c04`;wheel/sdist/SHA256SUMS 已经
draft 下载回验与第二干净 venv 重装后公开并设 `latest`。最终提交完整 **1205
passed + 48 skipped**(真 Kali `FOAM_INTEGRATION=1` `15 passed`),五 job CI
全绿,独立隔离安装与 11 次回环旅程及 TUI 只读冒烟通过;完整证据、资产 hash 与
公开未验证面(live 后端矩阵、R22/R32 真 Kali 实弹样本、`R30-C`/`R23-B/C` 暂缓项
及 v0.3.0 延续 UX 边界)见 `docs/releases/v0.4.0.md`。

**[v0.3.0 已发布](https://github.com/Moxxkidd/foam/releases/tag/v0.3.0)**
(2026-12-10):涵盖 R29-B 真 Kali protected 验收、Strix Target + Instruction
默认体验对齐、`LandingScreen` 与 `/model`、完整任务体验 R15–R20(统一 `/tasks`
与只读发现工作台、只读状态事件投影、`/finish` 优雅收尾、多行粘贴保护与
80/110/160 响应式导航、万级事件性能与 `ENOSPC` 韧性)及 VS Code `/exit`/
`Ctrl+D` 退出适配。annotated tag 指向 `746d4c4`;wheel/sdist/SHA256SUMS
已经 draft 下载回验与二次重装后公开并设 `latest`。最终提交完整 **1068
passed + 41 skipped**,五 job CI 全绿,独立隔离安装与回环旅程通过;完整证据
和资产 hash 见 `docs/releases/v0.3.0.md`。

已完成 1 人经 VS Code 集成终端 SSH 连 Kali 2025.3 自测;**≥3 位非开发者集中
试用(`R16-C`/`R17-C`)与多终端/本地 Linux 桌面原生 IME(`R19-AC03`)矩阵经用户
裁定公开标为未验证并延期**(不以 1 人自测或 `pilot` 冒充),窄屏
`TaskResultScreen` 截断与预览滚动体验记入已知边界待后续优化。

**[v0.2.0 已发布](https://github.com/Moxxkidd/foam/releases/tag/v0.2.0)**
(2026-11-14):包含 R10 研究结论、R11 Linux protected 执行边界、R12 预算与恢复、
R13 doctor/status、R14 误报/等待/能力解释改进及 R28 TUI 单写者锁。annotated tag
指向 `a107972`;wheel/sdist/SHA256SUMS 已经 draft 下载回验后公开并设 latest。
最终提交完整 **1003 passed + 41 skipped**,五 job CI 全绿,安装与组合旅程通过;
完整证据和资产 hash 见 `docs/releases/v0.2.0.md`。

R29-B 真实 Kali 验收经用户明确授权延期,AC01–AC04 未核销;本版只含 R29-A
文档与诊断约定,不宣称真实 Kali 安装或 protected 用户旅程已验证。

上一正式发布为 **[v0.1.3](https://github.com/Moxxkidd/foam/releases/tag/v0.1.3)**
(2026-10-24):包含 R06–R09 并承接未单独发布的 v0.1.2(R01–R05)全部变更。
annotated tag 指向 `fad75d9`,wheel/sdist/SHA256SUMS 已上传并下载回验;完整
记录见 `docs/releases/v0.1.3.md`。

- v0.1.2 不补打历史 tag,其剩余版本级验收由 v0.1.3 承接。
- 历史发布:v0.1.0 有 GitHub release;v0.1.1 仅有 tag,且当时包元数据
  仍为 0.1.0。历史 tag 不改动,异常记录于 `docs/releases/v0.1.2.md`。

## License

GPL-3.0-only,见 `LICENSE`。
