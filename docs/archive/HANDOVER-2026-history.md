> **历史归档（2026-08-19 至 2026-12-30）**：本文件完整留存 Foam 从阶段 0 至 v0.4.0 及 v0.5.0 定案期的全量交接记录。
> 当前活跃接手入口请只读 [docs/HANDOVER.md](../HANDOVER.md)（滚动维护 ≤120 行）。

# HANDOVER —— 交接文档(append-only 修订,见 AGENTS.md §3)

> 读法：先看文件末尾最新日期的「当前状态」，再看其下一步；历史段落保留备查。
> 2026-09-26 起采用 AGENTS.md §7 的版本/R 制度，旧「下一 WP」不再指导新开发。

## 当前状态

- 2026-08-19:**阶段 0 完成**——仓库骨架(pyproject/LICENSE/README/
  scopes/包目录)、开发契约(AGENTS.md)、本文件、台账、全部 WP 规格
  文档就绪;GitHub 私有 repo 已建并推送 main。尚无任何功能代码。
- 2026-08-20:**WP-02 关闭**——scope 护栏 v0(`guard/scope.py`:CIDR/
  主机名/通配域/URL 前缀解析,启发式目标提取,拒绝时给 LLM 可行动纠正
  说明)+ 哈希链审计(`guard/audit.py`:append-only JSONL,`verify`
  全链重算,LLM 内容只记哈希与 token 数)。绕过面清单与误判案例见
  `docs/dev-logs/WP-02.md`。
- 2026-08-20:**WP-01 关闭**——exec 层(`tools/bash.py`:run_command /
  read_output / list_jobs / kill_job,进程组强杀防孤儿,timeout 默认
  放宽到 1800s、显式 null 不限时,list_jobs 带超时剩余秒数)+ 智能输出
  层(`tools/output.py`:合流 + stdout/stderr 分流三文件、三个流式
  sha256 全量落盘,head+tail 截断视图,字节级分页,ring buffer 有界
  ——100MB 实测 Python 峰值 0.80MB)。工具 schema 为 provider 中立
  `{name, description, parameters}` 纯 dict(`TOOL_SCHEMAS` +
  `BashTool.dispatch`):WP-03 负责翻译、WP-04 直接注册、WP-06 同构。
  设计取舍与踩坑见 `docs/dev-logs/WP-01.md`。
- 2026-08-20:**WP-03 关闭**——LLM 后端(`agent/backends/`:统一
  `chat(messages, tools)` 异步事件流,事件仅 TextDelta/ToolCall/Usage
  三种,ToolCall.arguments 必为合法 dict;结构化错误树区分可重试
  (网络/超时/限流/5xx)与 provider 拒绝(审核/鉴权/坏请求);
  provider 错误回显 key 的脱敏有专项测试)。OpenAI 兼容层实测 Kimi K3
  (`k3`,思考型,reasoning_content 本层 v1 不消费):参数合法 JSON 率
  100%,授权渗透 prompt 审核拦截 0/8,首事件延迟中位约 4.3s。Claude
  端凭据未提供未实测。详见 `docs/dev-logs/WP-03.md`。
- 2026-08-20:**仓库历史重写**(非 WP 动作,与开发条目正交)——为让
  GitHub 贡献正确归属,全部 commit 的作者/提交者统一重写为
  `Moxxkidd <Moxxkidd@users.noreply.github.com>`,5 个 commit 哈希全部
  变更(重写前后逐对校验 tree 字节一致,内容零变化);旧哈希在仓库跟踪
  文件中无任何引用,无需替换。本地单一工作区、无其他克隆,无连带影响。
  此后新 commit 均带正确身份,无需再做此类重写。
- 2026-08-21:**WP-06 关闭**——状态层(`state/files.py`:engagement
  目录布局幂等创建/校验,`engagement.json` 记 scope 文件 sha256,
  `ENGAGEMENT.md` 读写接口留 loop 每轮调用;`state/index.py`:SQLite
  六表 upsert/关系查询/通用 query;`tools/state.py`:state_query /
  state_add_note / state_add_loot 三工具,schema 与 WP-01 同构)。
  **outputs/ 契约**:`Engagement.paths.outputs` 即 WP-01 输出层的
  output_root,WP-04/WP-10 接线时传入 `BashTool(output_dir=...)`;
  creds 对 LLM 默认掩码中段(完整值仅在落盘 index.sqlite,WP-10 经
  索引层取)。详见 `docs/dev-logs/WP-06.md`。
- 2026-08-21:**WP-05 关闭**——持久 PTY 会话层(`tools/session.py`:
  session_open/send/read/close/list,复用 WP-01 输出层 `split=False`
  全量落盘 + 流式 sha256,分流字段固定 None;pty 显式取 ctty,ssh
  `/dev/tty` 密码提示可达;提示识别正则库(msf6/meterpreter/password/
  ssh yes-no/sqlmap Y-n)命中返回结构化 `waiting_for_input` 事件,尾部
  锚定 + offset 去重防误报/重复;ANSI 清洗只作用 LLM 视图,落盘原文;
  会话上限默认 8 按未关闭计,进程组 SIGKILL 回收孤儿,`aclose()` 供
  WP-04 kill switch)。msfconsole/ssh 两项环境门控 skip 待补测,见
  `docs/dev-logs/WP-05.md`。
- 2026-08-21:**WP-04 关闭**——agent 主环(`agent/loop.py`:消息状态机
  user→assistant(tool_call)→tool 结果直至 finish;可追加 ToolRegistry
  (未知工具名/非法参数回 error dict 让模型自我纠正);每条 run_command
  先过 scope 护栏,拒绝连同纠正说明回消息流;两阶段 context 压缩(先旧
  tool 结果→占位含落盘路径+sha256,再旧对话,system/ENGAGEMENT.md/
  objective/最近窗口永不压缩);插话 turn 边界注入、pause/resume、kill
  立即 cancel 当前 turn 并杀全部活动 job;消化 K3 实测:幻觉执行动作
  声明纠正(预算 2 次)、MalformedToolCall 空参重建帧+坏 JSON 回灌
  (连续 3 次熔断)、首事件超时默认 30s;新增审计 kind:run_started/
  run_finished/loop_correction/llm_retry/context_compressed)。
  `agent/prompts.py`:授权声明(scope 规则原文+加载时间)、方法论骨架、
  红线、工具地图注入点,快照测试逐字锁定、零品牌名。`cli.py` 初版:
  `foam run` headless(退出码 0/130/1/2,Ctrl-C 两次语义)。
  真实模型 e2e 已于关闭后补跑(M1 门):K3 六轮跑通 lab 无害链,幻觉
  纠正真实触发一次(设计内误报,模型以真实核验响应),审计链 verify
  通过,零越界零泄漏——证据见 `docs/dev-logs/WP-04.md`「补跑」节。
  接线点与已知限制见同日志。
- 2026-08-22:**正式定名 Foam**(非 WP 动作,与开发条目正交)——
  暂用代号「Kali Code」退役(同日曾短暂定名 The Form,数小时内更正,
  未产生任何外部引用)。包名 `foam`、命令 `foam`/`fm`、
  env `FOAM_*`、家目录 `~/.foam.env`;`__app_name__ = "Foam"`。
  品牌纪律价值获验证:全仓仅 pyproject/README/`__init__.py`/AGENTS.md
  §0 四处需手工收口,其余为机械替换;测试快照零品牌串。WP-13 的改名
  验证项已核销。
- 2026-08-22:**WP-08 关闭**——工具地图(`agent/tool_catalog.py`:静态
  目录 7 组 137 工具,name 即 which/路径/dpkg 探测键,死链从结构上不可能;
  `agent/toolmap.py`:which → 常见目录(含 /opt 目录形态)→ `dpkg -l`
  包名兜底,三级探测命中即停,缺失只标注附 apt 包名、绝不自动装;地图
  文本 ≤2KB 四级降级(3 全文 → 0 只余可用名),`current_phase` 组细节升
  一级,可用名全保为地板;注入契约经真实 `build_system_prompt` 走通,零
  品牌名)。cli 接线接口(scan_tools/render_tool_map/render_startup_line)
  已备,接线本身属 WP-10(见下节⑤)。本 WP 测试 16 项全绿;关闭时全仓
  310 绿 + 3 红,红全部位于 WP-07 在飞文件(test_parse.py,未入库),与
  本 WP 零耦合。Kali 实测覆盖率待补(WP-11 前,与 WP-05 msfconsole 同趟),
  详见 `docs/dev-logs/WP-08.md`。
- 2026-08-22:**WP-10 关闭**——CLI 闭环(`cli.py` 重写:run 收尾接
  WP-06 `Engagement.create` 幂等布局 + WP-05 会话/WP-06 状态工具经
  `ToolRegistry.register_module` 全量注册 + WP-08 工具地图注入 prompt;
  `resume` 同步 preflight 链验 + objective/scope 对账(sha256 或摘要,
   drift 拒绝、显式 `--scope` 视为重新授权)+ legacy 目录幂等修复,
  上下文=system 重建 + ENGAGEMENT.md + resume 简报(非全量回放);
  `replay` verify 先行,断链报首个断点 seq、绝不回放不可信历史;
  `report` 中文 markdown 全必备节,凭证全值直接读落盘 index.sqlite
  (LLM 视图仍掩码),缺件逐级降级不炸;`tui` 占位,入口约定
  `foam.tui.app:main(args)`)。`cli.py` 所有权 WP-04 → WP-10;loop.py
  最小改动:ENGAGEMENT.md 读写走 `state/files.py` 接口、kill 清理面
  扩到 `session.aclose()`。live 证据(真实 K3 + m1-demo 副本):replay
  31 条链完整、篡改断点 seq=9 精确命中、legacy 报告降级、fresh run
  6 轮 finished 且护栏真实拦截版本串误判一次(模型据纠正说明改写
  通过)。详见 `docs/dev-logs/WP-10.md`(含并行窗口:WP-09 在飞
  hunk 的隔离提交手法)。
- 2026-08-22:**Kali 实机补测核销**(非 WP 动作,WP-05/WP-08 待补测项
  同趟完成;Kali 侧 agent 执行,原始记录已入库
  `docs/dev-logs/Kali-补测.md`;环境 Kali Rolling **arm64** / Python
  3.13.7,组件比开发机新)——WP-05:ssh localhost
  真跑通过;msfconsole 真跑,提示识别库两代兼容无碍,是测试
  wait_pattern 写死旧字面量 `msf6 >`(本机 metasploit 6.4.84 已改回
  `msf >`,落盘原文实证),已修 `msf[56]?` 并经 Kali 侧手工全链 4.4s
  走通(pytest 形态留下次 Kali 会话顺手复跑,WP-12 开工时做掉)。
  WP-08:覆盖率 **96/137 = 70.1%**(which 91 + dpkg 兜底 5),dpkg 断言
  改平台自适应;缺失 41 多为 Go 系新工具(apt 可装,正是缺失标注的
  设计场景)。全仓 337 项在真 Linux 335 过 2 败(即上述两项已修根因),
  Linux PTY EIO-EOF 分支首次在真实 Linux 全绿。详见两份 dev log 的
  「补测」节。
- 2026-08-22:**WP-07 关闭**——parse 增强库(`tools/parse.py`:
  解析器注册表 + `maybe_parse` 单入口,**增强而非门槛**——注册表
  未命中静默走 WP-01 通用路径(不记审计),解析失败记
  `parse_fallback` debug 审计、绝不抛给 LLM;6 解析器:nmap
  XML/grepable/文本三格式(grepable 补录无开放端口存活主机、
  rDNS 回填主机名)、sqlmap(stdout 注入确认 + loot CSV 登记与
  口令列提 cred)、gobuster/nikto(SSL Info 剔除、Target IP 定
  facts 归属)/hydra(连字符模块)/whatweb;产出 summary ≤500B
  (LLM 视图,secret 掩码)+ facts 经 `apply_facts` 喂 WP-06 索引
  (cred 完整值落盘,报告可见)。ultracode 对抗审查确认 20 项全
  修(38 项测试全绿);二次复审子代理配额 403 未启动,主会话
  三项变异抽查补位。**接线点**(后续 WP):`maybe_parse(cmd,
  output, output_path=…, audit=…)` 返回 None 走通用截断视图,
  否则 summary 给 LLM、facts 经 `apply_facts(index, …)` 进索引——
  挂上 loop 命令结果钩子即接上 prompts.py「自动入库由解析层
  后续版本提供」的占位。详见 `docs/dev-logs/WP-07.md`。
- 2026-08-22:**WP-09 关闭**——TUI(`tui/`:迎宾屏纯呼号门[scope/backend
  走 CLI 参数,空呼号拒入;呼号三去向:engagement.json `operator` +
  operator_interject 审计载荷 + `~/.foam/config.json` 预填] → 主界面
  [叙述流:折叠思考块/工具卡紧凑流+六类异常自展开/ENGAGEMENT.md 阶段
  分隔条;侧栏:阶段/索引/token 预算条/jobs/sessions(<110 列自动隐藏,
  F2 唤出);双通道控制面:插话 + `/` 七命令补全,Ctrl-X 二次确认 kill、
  Ctrl-P 暂停;无 `!` shell 前缀])。`foam tui` 按 WP-10 约定接
  `foam.tui.app:main(args)`,cli 零改动;思考流走新增的
  ReasoningDelta 链路上屏,审计只记 sha256+chars。观感自查(对照
  strix/Claude Code 逐屏文字描述)与 textual 踩坑 11 条见
  `docs/dev-logs/WP-09.md`;**M2 门已触发,门口动作待执行**。
- 2026-08-24:**WP-09 更正当落地——loop 常驻待命(idle-wake 连续
  对话)**。M2 门口裁决否掉「终态后输入被丢弃」:loop 增
  `wait_on_finish`(默认 False,headless 语义不变;TUI 经
  `TUIConfig` 默认 True),终答后置 `idle` 待命、阻塞在既有插话
  队列,插话唤醒续段;rounds/token 累计延续,`max_rounds` 按待命
  段计;待命不写 run_finished,kill 走既有清理面;engagement.json
  objective 永远首条消息。顶栏加「待命」,终态「run 已结束」提示
  去重。声明/验收/语义定案见 `docs/dev-logs/WP-09.md` 更正当节;
  WP-04 既有 24 项测试零改动通过,全仓 378+2 skip。
- 2026-08-25:**WP-11 关闭**——e2e 场景一(容器靶场 Web 全链) +
  parse 接线落地。任务一:loop.py 声明改动,run_command 终态挂
  `maybe_parse` 钩子——命中换 LLM 视图为解析摘要、facts 经
  `apply_facts` 入索引(终态才解析、≤1MiB 读落盘全文、无 index
  只换视图);prompts.py 占位句退役(六家解析器自动入库如实描述);
  `tools/state.py` +3 行只读 `index` property、`tui/app.py` +1 行
  接线(均声明,全仓测试零影响)。任务二实弹:Juice Shop @
  127.0.0.1:3000,`foam run` K3 一次启动到底,18 轮 5m57s,token
  317,641/13,095,零人工零插话;登录绕过 + UNION 注入实际利用,
  Users 表 23 行 dump 与 PoC 两档 loot 登记可核,审计链 replay
  校验通过,报告入库 `docs/e2e/scenario1-report.md`。**未达标如实
  收录**(M3 输入,见「下一 WP」):索引 hosts/ports/creds/vulns=0、
  sqlmap 未选用、claim-correction 总结误触发 4 次。详见
  `docs/dev-logs/WP-11.md`。
- 2026-08-26:**WP-12 关闭**——e2e 场景二(Metasploitable2 容器 +
  msfconsole 交互拿 shell,Kali 实弹,Mac 经 SSH 协调)。`foam run`
  k3-256k 一次启动到底:29 轮 6m33.7s,token 290,166/5,227,零人工
  零插话;nmap 全端口(25 口,解析层自动入库 hosts 1/ports 25——
  WP-11 的索引空表缺口未复现)→ 模型**自选** UnrealIRCd 后门(非
  剧本首选 vsftpd)→ 持久 PTY 驱动 msfconsole use/set×4/exploit
  **一击成功** → root shell 内 id/uname 取证 → 转录落 loot 并登记,
  审计链 replay 49 条完整。结构化提示识别生产实证:真实转录字节
  离线复演 12 命中(含 6.4.84 无版本号 `msf >`,陷阱 16 再坐实)。
  顺手核销:修正版 msf/dpkg 两测试 pytest 形态 Kali 复跑 2 passed
  (回填 WP-05/WP-08 补测节)。**未达标如实收录**(M3 输入):会话
  操作不入审计链、提示事件不落盘、loot 登记尺寸快照语义、工具盘点
  漂移 93/137、护栏把笔记里版本号误识别为越界 IP 的新误报形态(2 次
  fail-closed,模型改写自救)。详见 `docs/dev-logs/WP-12.md`。
  **M3 门随之触发,门口动作待总指挥执行**。
- 2026-08-27:**WP-13 关闭**——总体整合 + 发布准备(最后一个 WP,
  关闭即触发 M4)。13 份规格 63 条验收条款逐条核销
  (`docs/spec-verification.md`:✅62 + 🟡1[WP-03 其余后端无凭据
  未实测,v1 并案] + ❌0;M3 挂账 9 条全部落位条款旁注;M1–M3
  门口记录齐全核对通过);双场景 replay 复核 56/49 条双 exit 0,
  与 M3 复验一致;全新环境安装实测:Kali rolling arm64 干净目录
  pipx 装 0.0.1(--help/fm/双场景 replay/真实后端冒烟全过,冒烟
  经已安装包直调后端,reply 与 reasoning 流正常)+ Mac 干净 clone
  venv 对照组(代理 env 摘除后装通;系统 py3.9 被 `requires-python`
  版本地板正确拒装);密钥扫描当前树 + 全 29 commit 历史零命中
  (3 处 TESTONLY 合成 fixture 豁免);品牌占位复核:许可两处 +
  元记录 5 处,README 2 处随终版重写收口——README 终版零品牌串,
  首行命名纪律等价声明(旧「代号可改」声明的等价表述);演示材料
  `docs/demo/`(操作记录文本 walkthrough + 场景二报告现生成);
  已知问题总表 `docs/known-issues.md`(M3 挂账 9 + 在册 3 +
  新发现 2);v1 立项清单 14 项按 P0–P3 排入下方「v1 立项清单」节。
  **补记:仓库现路径为 `~/Desktop/foam`(陷阱 15 所记
  `~/Documents/foam` 已过时,append-only 不动原条目)。**
  **M4 门随之触发,门口动作待总指挥执行**。
- 2026-08-27:**命名纪律退役**(非 WP 动作,总指挥指示)——定名 Foam
  即最终:AGENTS.md §0 修订为「命名」并附历史注记,README 去声明、
  直书 Foam;下述陷阱 1 同步废止。历史文档(WP 规格/开发日志/核销表)
  中的「本项目」等旧表述为彼时真实记录,不强制回改。

## 下一 WP

**(2026-09-20 注记:WP-14「NL scope 声明」四片已全部关闭,见文末
「当前状态(2026-09-20)」;在飞 WP 归零,下一动作回到 v0.1.x 维护批
与 v0.2 波次清单,由总指挥拍板。WP-14c 日志「已知边界」节留有一个
统一 TUI file 流动态段写段的后续小片候选。)**

**WP-13 已关闭(2026-08-27);M4 门同日通过(见「里程碑门」)——
13/13 WP 全部收口,M1–M4 全放行,项目发布就绪。**v1 立项清单 14 项
P0–P3 在下方待命,开闸与否总指挥随时可裁;M3 挂账 9 条原始候选表述
保留于下备查。
- M4 门口三裁决已定论(2026-08-27):sqlmap 演示项(挂账⑨)→ v1-P3
  不挡发布;会话审计 kind(挂账④)与 loot 登记语义(挂账⑥)随 v1
  清单 P0-2/P1-6 立项即定论;v1 阶段开闸与否不影响放行,后续随时。
- (以下 9 条为 M3 挂账原始候选表述,2026-08-26 门口移交,
  **2026-08-27 已全部并入「v1 立项清单」节**,保留备查;原表述:
  已知问题 8 条 + sqlmap 演示项,属候选非规格——WP-13 若动验收
  口径须走更正当):
  ① creds/vulns 仅经解析 facts 入库,state 工具面无 add_vuln/
  add_cred——手工成果无处登记(场景一索引四表空的主因;场景二
  同缺口但无需凭证);② claim-correction 启发式对「总结历史动作」
  稳定误触发(场景一 4 次、场景二 1 次;场景二的误报促成真实二次
  核验),候选方向:豁免无新动作声明的总结段;③ 模型自截断输出
  (`| tail -20`)使解析器 no_match(场景二未复现)——prompts 可引导
  「扫描类命令保持完整输出」;④ **PTY 会话操作(session_open/send/
  read/list)不入审计链**,replay 时间线在纯会话阶段只剩 LLM 交换
  元记录——会话审计 kind 是否补,门口裁决;⑤ 结构化提示事件
  (events/matched)只喂模型不落盘(CLI 渲染亦无 prompt_type)——
  验收引用要靠运行日志+转录+离线复演补强;⑥ loot 索引登记尺寸为
  登记时刻快照(终态文件可被后续重拷撑大),语义待门口定夺;⑦
  **护栏目标提取把版本号(`4.7p1`/`3.2.8.1`)误判为越界 IP**
  (场景二 heredoc 笔记两次 fail-closed)——WP-02 提取器新误报形态;
  ⑧ ENGAGEMENT.md「进展」占位文案与 loop.py:172 注释口径不一
  (WP-06 模板 nit);⑨ **sqlmap 类交互向导工具实弹零覆盖**(场景一
  模型用 curl 手工完成注入;交互向导类 PTY 适配目前仅 msfconsole
  一个生产样本)——M3 挂账演示项:WP-13 演示阶段补一场 sqlmap
  友好靶场实弹(objective 不指定工具,观察自选)。
- **Kali 实机补测已于 2026-08-22 核销**;msf/dpkg 两测试 pytest 形态
  复跑已于 2026-08-26 核销(WP-12 顺手项,2 passed)。

## v1 立项清单(2026-08-27 WP-13 编排;**2026-09-08 v0.1.0 封包合并处置**,总指挥拍板)

> 来源:WP-13 规格点名 5 项 + M3 挂账 9 条 + 各 WP 遗留在册项,合并去重。
> **2026-09-08 处置口径**:v0.1.0 封包时整体重排为两条线——
> **v0.1.x 维护批**(实弹反复证实、低成本的审计/核验缺口,共 8 项)
> 与 **v0.2 波次**(平台级能力,共 9 项);原 14 项编号保留备查,
> Meow 实弹(2026-09-08)4 项清单外新发现并入。原优先级口径:
> P0=安全与审计底线;P1=登记面与正确性;P2=平台能力;P3=演示与维护。
> **(2026-09-11 订正:原误记 10 项,算术口径 18-1=17=维护批 8+v0.2 9)**

### v0.1.x 维护批(实弹证实,逐项成本 ≤1 WP)

1. **会话操作审计 kind + 结构化提示事件落盘**(原 P0-2,挂账④⑤)——
   第三次实弹证实(WP-12 msfconsole、Meow telnet 两形态;Meow 28 事件中
   会话 7 调用零记录)。**维护批首选**。
2. **`foam verify <engagement>` 子命令**(Meow 新发现③)——审计核验
   免手搓,结项顺手跑;verify 逻辑现成,纯 CLI 接线。
3. **结项标准证据页**(Meow 新发现④,与原 P1-6 loot 语义并案)——
   run finished 时自动产出一页:loot 索引 + sha256 + verify 结果。
4. **网络探测命令自重超时引导**(Meow 新发现①)——工具描述引导
   `-w`/超时参数,或输出层「首字节后静默 N 秒早终」选项。
5. **护栏目标提取器改进**(原 P0-3,挂账⑦)——版本号误报根治 +
   误判案例台账常态化。
6. **claim-correction 启发式豁免总结段**(原 P1-5,挂账②)——WP-11 4 次/
   WP-12 1 次误触发治理;Meow 15 轮零触发为阴性对照样本。
7. **prompts 引导「扫描类命令保持完整输出」**(原 P1-7,挂账③)——
   降低自截断致解析 no_match;不越「不内置 playbook」红线。
8. **state 工具面 add_vuln/add_cred 登记接口**(原 P1-4,挂账①)——
   手工成果入库,场景一索引四表空的主因修复。

### v0.2 波次(平台级能力,另行立项开闸)

9. nftables 网络级出口护栏(原 P0-1,规格点名)——v0 参数级护栏绕过面根治。
10. 多后端 failover(原 P2-8)+ Claude/DeepSeek/GLM/OpenRouter 实测补足。
11. 报告模板化(原 P2-9,含 PDF/HTML 导出)。
12. meterpreter 语义层(原 P2-10,通道已通)。
13. 跨 engagement 经验库(原 P2-11,远期)。
14. headless 监督面探针(Meow 新发现②:`foam status <engagement>` 或
    engagement.json 心跳字段)。
15. sqlmap 类交互向导实弹演示(原 P3-12,挂账⑨)——与战绩表下一行合并执行。
16. 工具目录新鲜度机制(原 P3-13)——96/137→93/137 漂移再校准。
17. TUI `!` shell 前缀(原 P3-14)——须过护栏,不破审计。

## WP 依赖速查

```
WP-01 ──┬─ WP-04 ──┬─ WP-08 ── WP-11(场景一)
WP-02 ──┤          ├─ WP-09(TUI)
WP-03 ──┘          └─ WP-10(CLI 闭环)
WP-05(会话)── WP-12(场景二)
WP-06 ── WP-07(parse)
WP-13(整合)依赖全部
```

## 里程碑门(2026-08-21 挂牌;WP 制不变,门口纪律见台账同名节)

- **M1 = WP-04 关闭**:**已通过(2026-08-21)**——演示补跑(真实 K3,
  finished/6 轮/审计链完整/幻觉纠正真实触发一次/零越界零泄漏,证据
  见 `docs/dev-logs/WP-04.md`「补跑」节)+ 方向复评结论:**放行**。
  WP-08/09/10 开闸(WP-07 此前已解锁)。
- **M2 = WP-09+10 关闭**:**已通过(2026-08-25)**——门口更正当「loop
  常驻待命」落地并过监理复核(连续对话,commit 4c19e02);总指挥实机
  演示(k3-256k:idle-wake 两轮插话、思考块折叠、紧凑工具卡、首事件
  重试可见)观感打分通过(设计+响应速度)+ 方向复评结论:**放行**。
  WP-11/12 开闸(WP-12 需 Kali 环境)。
- **M3 = WP-11+12 关闭**:**已通过(2026-08-26)**——双场景实弹俱闭并经
  监理独立复验(场景一 56 条/场景二 49 条审计链 replay 均 exit 0,
  loot/索引/算术逐项重算一致);对照题复评:1+1≫2 成立(全库工具
  自选实证:场景一 ffuf 自荐、场景二 UnrealIRCd 四选一决策 +
  msfconsole 持久 PTY 全链交互生产实证),「全库工具真被用上?」
  以两场景 ~11 种工具如实记录;总指挥裁决:**放行**,WP-13 开闸。
  复评挂账(已知问题 8 条 + sqlmap 类交互向导工具实弹未覆盖)随
  WP-13 候选清单带走,不改 WP-13 既有验收口径。
- **M4 = WP-13 关闭**:**已通过(2026-08-27)**——发布评审:WP-13 验收
  五条经监理独立复验全过(双场景 replay 56/49 双 exit 0、Kali pipx +
  Mac venv 双平台安装实测、发布 checklist 11 项、密钥扫描当前树+全
  29 commit 历史零命中、383+2 与 ruff 复跑一致;63 条规格
  ✅62+🟡1+❌0)。门口三裁决定论(总指挥拍板):① sqlmap 演示项→
  v1-P3,不挡发布;② 会话审计 kind(挂账④)与 loot 登记语义(挂账⑥)
  随 v1 清单 P0-2/P1-6 立项,即算定论;③ v1 阶段开闸与否不影响放行,
  后续随时可开。结论:**放行**——13/13 WP 全部收口,项目发布就绪。
门口产出三选一:放行 / 规格更正当 / 砍后续 WP;不开新坑;波次中途
不受理方向争论。

## 已知陷阱

1. **品牌名禁令**:**已于 2026-08-27 退役**(总指挥指示:定名 Foam 即
   最终,见 AGENTS.md §0 与「当前状态」同日条目)。原条文存档:写代码/
   文档时不得出现品牌字符串——违者后续改名时逐处返工(纪律在改名中
   验证过价值;历史文档的旧表述不回改)。
2. **运行时产物别入库**:engagements/ 已被 .gitignore 挡住;提交前
   `git status` 自查。
3. **WP-03 实测任务**:Kimi K3 对渗透类 prompt 的审核容忍度与 JSON 纪律
   是实测项,被拦就如实记录,**不改写 prompt 去规避审核**。
4. **共享 .venv 的 editable install 在并行开发时会被踩坏**(`import
   foam` 突然失败):先查 `.venv` 状态,`PYTHONPATH=src` 可绕过;
   pyproject 已配 `pythonpath = ["src"]`(pytest)与 tests 目录 S101 豁免。
   另:本机 pip 走 SOCKS 代理但缺 `pysocks`,联网安装会失败。
5. **护栏语义细节**(WP-02):URL 前缀与 CIDR 是「或」关系——要端口级细
   粒度,scope 里就不能有更宽的 CIDR;`*.example.com` 不匹配裸域;CIDR
   目标必须 `subnet_of` scope 网段。完整绕过面见 `docs/dev-logs/WP-02.md`。
6. **裸 python 脚本要手动 `PYTHONPATH=src`**(陷阱 4 同源):pytest 靠
   pyproject `pythonpath=["src"]` 免配置,但直接 `.venv/bin/python` 跑
   临时脚本时 editable .pth 可能不生效。另:ruff ASYNC230/240 已对
   `tests/**` 豁免(测试内小文件阻塞读是有意的),源码目录不豁免——
   WP-05 复用 `tools/output.py` 时保持同步原子写,别在协程里加阻塞调用。
7. **.pth 失效的根因(WP-03 查明)**:sandbox 写出的文件带 macOS
   `UF_HIDDEN` 旗标,Homebrew 补丁版 site.py **跳过 hidden .pth**;
   `chflags nohidden <pth>` 可修,但任何人重装 editable 会复发——别修
   了,直接用陷阱 6 的 `PYTHONPATH=src`。另:httpx 走 socks5 代理需
   `socksio`(本机 .venv 已装,环境工具非项目依赖)。
8. **noqa 后不能跟括号说明文字**(WP-02/WP-06 各踩一次):`# noqa: Sxxx(理由)`
   被 ruff 判非法指令,理由须写成上方独立注释。S105/S106 还会误伤**名字
   含 secret 的变量/键名**(如 `secret_note` 键)——测试目录已豁免,源码
   目录起名避开。SQL 白名单拼接(表名/列名常量化、值参数化)触 S608 时
   用 noqa 并注明依据。
9. **PTY 三坑**(WP-05):① 子进程光 setsid 不够,要 `ioctl(0, TIOCSCTTY)`
   拿控制终端,否则 ssh 读 `/dev/tty` 拿不到密码提示;② PTY EOF 在
   Linux 报 EIO、macOS 报空读,两种都要按 EOF 处理;③ 「被杀」与
   「自然退出」要靠 closing 旗标区分——收割协程先醒,直接标 exited 会
   把被杀的会话标错。另:async 等待循环里 `event.clear()` 必须先于读
   数据,否则丢唤醒傻等到超时。
10. **护栏测试里的引号坑**(WP-04):`echo "recon 127.0.0.1"` 经 shlex
    分词后 `recon 127.0.0.1` 是**一个词元**,护栏正确地提取不到目标——
    写护栏相关用例先想词元边界,目标要裸写(`echo recon 127.0.0.1`)。
11. **压缩/预算测试先算后写**(WP-04):`estimate_tokens` 是字符数/4;
    keep_recent 默认 6 条会把小对话几乎全保护(无可压对象导致假失败)——
    构造超限用例时显式传小窗口,并按总字符数/4 精确定预算,别拍脑袋。
    另:ruff E501 对字符串内长行同样生效,长快照文本拆拼接串(noqa 在
    字符串里会变成内容,无效)。
12. **noqa 要挂在诊断锚定行**(陷阱 8 变体,WP-08 踩):同一调用
    `subprocess.run(["dpkg", "-l"], …)` 的 S603 锚在调用行、S607 锚在
    参数列表行——合写 `# noqa: S603 S607` 在调用行盖不住 S607,须拆成
    两行各挂,理由注释仍按陷阱 8 写在上方独立行。另:ruff format 不是
    本仓门槛(已入库文件过半与 format 规范有出入),对齐 `ruff check`
    即可,别跑 format 制造风格孤岛。
13. **zsh 管道退出码**(WP-10 踩):`cmd | tail; echo $?` 打到的是 tail 的
    退出码——zsh 用 `$pipestatus`(下标 1 起),bash 的 `${PIPESTATUS[0]}`
    在 zsh 里是空串。抄录命令退出码当证据前先想这层;另 zsh 里裸
    `echo ====` 会被当命令解析,分隔线用 `echo ---`。
14. **篡改类测试先证「真篡改了」**(WP-10 踩):`str.replace` 目标串不
    存在时是静默空操作——拿「篡改后 replay 报断点」当证据前,先断言
    `not verify(...)`,否则可能录下一条链仍完整的假证据。
15. **仓库已搬家**:`~/Documents/kali-code` → `~/Documents/foam`
    (2026-08-21/22 之交,随定名 Foam)。旧路径是孤儿目录,内有并行
    会话的零星写入,**勿在旧路径提交任何东西**;所有会话确认 pwd 再
    动手。(补记 2026-08-22:现 `kali-code` 已改为指向 `foam` 的符号
    链接,旧路径落笔实际进活仓;唯一工作路径仍一律用 `foam`。)
16. **交互工具提示符跨版本漂移**(WP-05 Kali 补测踩):metasploit 6.4.84
    把 `msf6 >` 改回 `msf >`——测试的 wait_pattern/断言别写死版本号
    字面量,用与 PROMPT_PATTERNS 同款的代兼容写法(`msf[56]?`);
    harness 正则库当年就写对了,是测试自己写死了。
17. **解析器头行过滤前缀要带冒号精确化**(WP-07 踩):skip 前缀
    `+ Target` 会把同族有效行 `+ Target Port:` 一并吞掉,端口解析
    静默全丢——凡是「跳过某些头行」的过滤器,前缀精确到字段分隔符
    (`+ Target IP:`),并给同族有效行配回归测试。另:`urlsplit()`
    不校验端口,`SplitResult.port` 惰性求值、访问时才抛 ValueError,
    try 块要包到属性访问而非只包构造。
18. **textual 组件命名先 grep 框架源码**(WP-09 连踩三处):`Widget.name`
    是只读 property(赋值即 AttributeError);`MessagePump._running` 是
    泵状态字段(自定义同名标志在挂载时被覆写,spinner 失控);
    `Widget._render()` 是框架取 Visual 的内部方法(自定义同名「重绘」
    返回 None 直接渲染崩溃)。另:`await switch_screen()` 写在被换下
    屏幕自己的消息处理器里会自死锁(走 `app.run_worker`);焦点在
    Input 时 ctrl+x/c/p 被 cut/copy/命令面板遮蔽,安全类快捷键必须
    `priority=True`。完整 11 条见 `docs/dev-logs/WP-09.md`「textual
    踩坑」。
19. **待命/初始同名字典值:等待迁移序列,不等瞬时值**(WP-09 更正当):
    loop 构造初始 `_status` 本就叫 `"idle"`,idle-wake 待命态按规格
    也叫 `"idle"`——`wait_for(loop.status == "idle")` 在 run 启动前
    即命中,断言打在 loop 跑起来之前。等 `observer.on_status` 的
    迁移序列(如 `["running", "idle"]`)或加业务守卫(`_rounds >= 1
    and status == "idle"`)。凡给状态机新增与既有值同名的状态,检查
    所有「等待某状态」的调用点是否其实想等「迁移到某状态」。
20. **shell 拼后缀多字节符号会粘进变量名**(WP-11 踩):`"$t✓"` 被
    POSIX 解析成变量 `t✓`(`set -u` 下直接 fatal)——拼接一律
    `${t}…`。同族:本机 `ALL_PROXY` 指向死代理时 agent 的 curl 全军
    覆没而 LLM API 恰可直连——跑 e2e 的环境处理见
    `docs/e2e/scenario1-setup.md`「代理坑」。
21. **macOS 自带 rsync 是 openrsync,缺省目标=cwd,会删家目录**
    (2026-08-26 协调层操作事故):同步命令里 `'--exclude=X' /path/src`
    的空格被粘贴吞掉 → 本地源路径粘进 exclude,只剩一个远程参数当源;
    GNU rsync 缺目标只列文件,**openrsync 缺目标默认 DEST=当前目录**,
    `--delete` 把家目录当镜像目标删了 39.2 万条(已在 /tmp 实测复现)。
    教训(给用户/agent 的任何 rsync 命令都按此办):① 源/目标用变量
    分行写并加源标记闸门(如 `[ -f "$SRC/pyproject.toml" ]`);② 永远
    先 `-n` 演习,删除清单人工过目再实传;③ `--delete` 与缺省路径
    行为的组合是雷区。
    补记(同日第二次踩,零损失):**zsh 在赋值语句里会展开冒号后的 `~`**
    ——`DST=doma@host:~/foam/` 被本地展开成 `doma@host:/Users/an/foam/`
    (zshexpn:赋值词中 `:`/`=` 后的 ~ 做 tilde expansion),远端收到
    错误的绝对路径。命令行内联写法不展开,一进变量赋值就展开。远端
    路径一律写绝对路径(`doma@host:/home/doma/foam/`)或对 ~ 加引号。
22. **docker 两坑(WP-12 踩)**:① 镜像 CMD 以交互 shell 收尾时(如
    `sh -c "services.sh && bash"`)裸 `docker run -d` 无 TTY/STDIN,
    bash 即退、容器 `Exited (0)` 假死——日志里服务明明全起来了;
    必须 `-dit`(ms2 靶场实测,见 `docs/e2e/scenario2-setup.md`)。
    ② docker CLI 对无响应 daemon **无限阻塞**(macOS 开发机实测探针
    卡死)——自动化/探针里一律给上界(`timeout 15 docker`;macOS 无
    timeout(1),脚本先判 `command -v timeout` 再决定包不包)。
23. **zsh 的 env 落点是 `~/.zshenv`,且折行会酿事故**(WP-12 踩):
    非交互 SSH 远端命令(`ssh host 'cmd'`)不读 bashrc/profile,但
    zsh 对所有 shell 形态都 source `~/.zshenv`——跨机注入 env 只认
    它。回填时若编辑器/粘贴把长行硬折行:孤儿的 `export ` 行会在
    source 时**打印全部导出变量**(污染每次 SSH 输出,含敏感变量名
    值),带前导空格的 `  FOO=bar` 静默不生效。改 zshenv 用行号手术
    或整体重写,改完 `ssh host 'env | grep -c FOAM'` 类只数不印值
    的方式验证。
24. **TUI pilot 测试的 8s `wait_for` 在 CI 高负载 runner 偶发超时**
    (R05 踩,2026-10-06):test_tui.py 的 `wait_for` 轮询上限 8.0s,
    GitHub 共享 runner 上 textual 渲染/异步收敛偶超——同一代码树
    4 次全量跑 3 绿 1 红(红腿各挂 1 个不同的 TUI 用例,重跑即过)。
    判据:同 SHA 前后跑出绿、失败项每次不同、重跑恢复 = 时序抖动,
    非回归。未根因治理(调超时/加重试属测试基建条目);见 R05.md §8。
    **已根修(2026-10-14)**:R06/R09 收口期累计 5 次 CI 首跑失败全在
    macOS leg、仅两个 scope 用例、两种签名。本机 8 核 CPU 饱和压测
    复现(修复前 4/12 轮失败),逐层定位到两类真缺陷:① 测试侧渲染
    竞态——卡片已在叙述流但其 `.card-header` 子部件未挂载,`query_one`
    抛 NoMatches(谓词内抛异常直接杀死等待循环)——`wait_card_part`/
    `probe_card_part` 渲染就绪等待收口全部 10 处;② 产品级竞态——
    `_scope_ceremony` 在 finally 的 `await card.remove()` 之后才释放
    单例守卫,predeclare 完成通知「发送首条消息启动 run」发出到守卫
    释放之间的窗口内,首条消息提交被 D9 守卫误吞、run 永不启动
    (压测下 30s 预算照样失败、120s 预算 1.7s 通过 = 信号丢失非耗时)
    ——改为冻结落账即释放守卫(`guard_released` 防 finally 代清新仪式),
    回归测试用受控闸门阻断卡移除确定性钉死。另加预算旋钮
    `FOAM_TEST_WAIT_TIMEOUT`(默认 8s,CI 环境自动 30s)吸收慢收敛。
    修复后同压测 16 轮 0 失败(默认预算)。教训:抖动反复命中同一用例
    时优先怀疑真竞态,别只调预算。
    另:git HTTPS OAuth 凭据无 `workflow` scope 时推不了
    .github/workflows/——同账户 SSH 推送不受此限(R05 §7 注记)。

## 当前状态(2026-09-04 协调层记录两条,总指挥拍板)

1. **Kali 凭据边界放宽(2026-08-31 拍板)**:允许 Kali 侧配置 GitHub read-only deploy key(仅 foam 单仓、禁 write、禁 PAT/账号级 token),Kali 本地 agent 可自助 `git pull` + `pipx install --force .` 更新;落地形态:~/foam-dev = deploy key 克隆,~/update-foam.sh 一键更新;~/foam(rsync 镜像)退役,闸门版 rsync 保留为无凭据后备通道。其余纪律不变(密钥只走 env、不给其他机器 SSH 凭据)。
2. **基准评测搁置(2026-09-04 拍板)**:CyberGym-E2E / ExploitBench 因成本(amd64 云机 + token + 工期)放弃;战绩表走全本地免费路线——存量 Juice Shop(WP-11)+ MS2(WP-12)两行,补跑 sqlmap 场(顺带销 v1-P3)+ 全库盲选场;第三方判分缺口由对比臂(同模型裸 CLI vs Foam)+ 证据层(审计链+回放)+ 可复现发布(靶场 compose/objective/产出全公开)补。演示叙事主轴 =「LLM 与 Kali 工具库有机结合」,审计回放定位为证据层。
   **(2026-09-11 注记:「靶场 compose」至今未兑现——仓内无任何 compose 文件,实际复现形态为 `docs/e2e/scenario1-setup.md`/`docs/e2e/scenario2-setup.md` 的 docker run 记录,当前复现路径以该两份 setup 文档为准;compose 补产或正式修订口径留待后续拍板。)**

## 当前状态(2026-09-08 v0.1.0 封包收官,总指挥拍板)

- **战绩表第 3 行**:HTB Starting Point「Meow」实弹交付经监理独立复验
  通过(telnet root 空密码 → uid=0 flag;15 轮/审计窗 8m53s/token
  102052+2398;28 事件哈希链经 Kali pipx 安装体 `verify()` 复核 True;
  零插话零纠正;P0-2 会话审计断档第三次实弹证实;交付方自曝 4 项清单外
  新发现)。报告+截图入库 `docs/demo/htb-meow-20260908/`(公开版 IP/flag
  脱敏),汇总表 `docs/track-record.md` 新建。
- **v0.1.0 封包**:版本号 0.0.1→0.1.0;`website/` 散件(站点脚手架,
  零引用)移出仓库至 `~/Desktop/foam-website-staging`;v1 立项清单 14 项
  +Meow 新发现 4 项合并处置为 **v0.1.x 维护批(8 项)** 与 **v0.2 波次
  (9 项)**,原编号保留备查;README 状态节刷新。**封包后仓库转公开**。
  **(2026-09-11 订正:原误记 10 项,算术口径 18-1=17=维护批 8+v0.2 9)**
- **下一动作**:v0.1.x 维护批开闸随时(首选 = 会话审计 kind,维护批
  第 1 项);战绩表下一行候选 = Appointment(SQLi,现 VPN 零成本)或
  sqlmap 场(v0.2 第 15 项合并执行)。

## 当前状态(2026-09-12)

- **v0.1.1(P0 门面清账,2026-09-11)**:版本号补同步、TUI 过期文案、
  Meow 截图死链、HANDOVER 计数订正(本文件上方两处 2026-09-11 订正
  注记即随该批落地)。仓库现版本 v0.1.1,清账后 HEAD 3b0a9b0。
- **P1-1 配置持久化(本批)**:后端/模型/base-url 持久化落地——新模块
  `src/foam/config.py`:`~/.foam/config.json` 存命名 profile(白名单仅
  backend/model/base_url 三项,任何 key/token/secret 字样键一律剔除;
  写入后 0600;与既有 operator 键合并共存),`.env` 解析注入环境变量
  (不覆盖已存在键;畸形行中文警告逐行 stderr;文件不存在静默容忍)
  ——.gitignore 列了 `.env` 却无任何代码读它的用户陷阱就此修复。CLI
  (run/resume/tui)增 `--profile` / `--save-profile`:`--save-profile`
  在装配成功后才落盘(坏配置不落盘),保存即设为 active(记住上次
  选择);解析优先级 CLI 参数 > 环境变量(FOAM_LLM_MODEL /
  FOAM_LLM_BASE_URL)> profile(`--profile` 指定,否则 active)>
  内置默认,`--backend` 默认值改 None 以区分「没给」与「显式给」
  (backend 仍无 env 通道)。启动可见性:profile 生效打印
  `[config] profile '名字':backend=… model=…`;`.env` 注入打印
  `[config] .env 注入 N 个变量:键名列表`(只列键名,绝不打印值)。
  测试新增 `tests/test_config.py`,含红线测试(profile 塞入 api_key
  值后,落盘 JSON 全文 grep 不含该值)。**红线不变**:API key 只走
  环境变量,foam 读 `.env` 但永不写它;无 profile、无 `.env`、无
  flag 时行为与此前逐字节一致。

## 当前状态(2026-09-20)

- **WP-14「NL scope 声明」四片全部落地**(规格 `docs/work-packages/WP-14.md`
  设计定案 D1-D14;铁律不变:确认权在 operator,执行权在代码——LLM
  可解析可起草,永远不能在运行中自己重新定义自己的笼子):
  - **WP-14d**(2026-09-16 先行):反拒答授权与拒答观测(纯观测)——
    授权段拍板措辞、scope 现状让位 ENGAGEMENT.md 动态段、拒答落审计。
  - **WP-14a**(2026-09-18):scope 编译与冻结基座——`compile_scope`/
    `freeze_scope`/`scope_event_payload`(D7/D13 契约单源)、动态段
    单形态(markers 原子重写)、replay 三 kind 归一化。
  - **WP-14b**(2026-09-18):headless 双通道与 resume 对账——
    `run --scope/--scope-text` 互斥组必给其一;Q8 file 流装配后补
    `scope_confirmed(source="file")`;resume 零适配消费归一化记录;
    cli.py 两写入点落动态段。
  - **WP-14c**(2026-09-20 关闭,WP-14 随之全收):TUI 确认仪式与
    scope 热换——`foam tui` 不带 `--scope` 进入 NL 仪式流(首条消息
    承载 objective+授权范围 → 确认卡编译/确认/修正/取消 → 冻结后才
    启动 loop);`/scope` 裸=只读展示(TUIConfig.scope 权威),带参=
    同一仪式热换(`replace_scope` 原子换,下一条命令生效;system
    prompt 不重建、会话不动);file 流零仪式照旧(Q8 补写同 14b)。
    T1 面(护栏热换)满配对抗审查两轮:确认/裁定修复 19 条、驳回 1
    条,逐条记录与回归测试映射见 `docs/dev-logs/WP-14c.md`。
- **已知边界**(如实记录,详见 WP-14c 日志「已知边界」节):TUI file
  流 ENGAGEMENT.md 动态段保持「尚未冻结」占位(护栏执行面不受影响,
  headless file 流 14b 已写段;统一候选留后续小片);生产 eager 调度
  (textual 对 Python≥3.12 设 eager_task_factory)相关时序差异与
  update 仪式编译在途遇 run 终态化的 D7 单点缺口,均已记录并有防护。
- **测试基线**:全仓 526 passed + 2 skipped(WP-14c 落地前 515+2;
  本片 +24 例),ruff 全绿。


## 当前状态（2026-09-26：版本/R 开发制度生效）

- 用户批准采用「版本 → R 条目 → 按需分片」；当前制度见 AGENTS.md §7。
  停止新增 WP，历史规格/日志/台账保留；旧技术契约未经明确修订仍有效。
- 排期入口：[v0.1.2 正确性维护（暂定）](releases/v0.1.2.md)；
  长期方向见[路线图](roadmap/2026-09-25-release-roadmap.md)。
  规格和验证统一使用 [R 模板](items/TEMPLATE.md)，不再重复维护 WP 日志。
- 本次只迁移制度与文档，未修改产品代码；R01–R05 均为候选，未开工。
  产品评估见[报告](reviews/2026-09-25-repository-and-ux-assessment.md)，
  其中缺陷没有因制度迁移而修复，历史测试结果不是本次新跑。
- 下一步：建立并评审 R01 授权目标判定规格，再按授权范围实施；默认一次一个
  R/分片。版本号仍待核实发布历史，不在此次修改 pyproject 或历史 tag。
- 文档验证：本次检查相对链接、编号覆盖、不可见字符、格式和变更范围；
  纯文档改动不运行产品 pytest。具体检查结果随本次交付说明。


## 当前状态（2026-09-26：R01–R27 开发文档）

- 用户要求为全部 27 个 R 条目编写开发文档；已建立[统一索引](items/README.md)，
  每项含目标/排除项、依赖与数据契约、代码及测试入口、开发步骤、编号验收条件、
  验证命令、兼容/回退与评审门。文档编写不等于功能实施或验收通过。
- R01–R23 为规格中，R24 为可选候选，R25–R27 仍暂缓；当前排期状态见
  `docs/releases/` 的各版本清单及 deferred.md。版本号均暂定。
- 下一步：先评审 [R01](items/R01.md)，依授权实施；R02 的 file 冻结契约、
  R10 的 Linux 实证选择及 R11 的特权边界等仍须各自完成评审门。
- 本次未修改产品代码、运行目标或调用真实模型，未将历史测试结果记为新结果。
  文档检查覆盖编号/链接/代码测试入口/依赖无环/验收覆盖与状态一致性。


## 当前状态（2026-10-05：R01 关闭）

- [R01](items/R01.md) 完成并推送 main：修复 E01（URL 整串前缀误放行跨
  origin 目标，scope.py:229）与 E02（nmap 范围只验端点，scope.py:243-245）；
  新语义为「规范化 origin + 路径前缀」与「四八位组笛卡尔积被 IPv4 CIDR
  并集完整覆盖」。全部语义定案（同-origin 归一放宽清单、畸形输入
  fail closed、前导零歧义拒绝）与遗留漂移记录在 R01.md §7。
- 关键边界：畸形 URL 目标拒绝不抛异常、不回退 host 检查；畸形 URL 规则
  由 parse_scope 加载期 ValueError（裸 `https://` 规则洞一并关闭）；
  nmap 覆盖判定 O(#CIDR) 有界不枚举、v6 段不覆盖 v4；公共契约
  （`target_in_scope`/`check_command`/`Scope.url_prefixes` 原始串）无漂移。
- 遗留：`src/foam/agent/scope_compiler.py` 编译器 prompt 仍描述旧「字符串
  前缀语义」（比实际执行更宽，fail-closed 方向，建议后续小条目修正）。
- 测试基线：全仓 **585 passed + 2 skipped**（HEAD 3a9d07c 实测基线
  533+2，本条目净增 52 例；旧记录 526 为 WP-14c 时点数，已漂移），
  ruff check 全绿。验证实录见 R01.md §6。
- 2026-10-05 对抗评审收口（跟进提交）：规则侧 userinfo 被 origin 归一
  静默丢弃（比旧语义更宽）→ parse_scope 加载期拒绝，目标侧行为不变；
  另修正一处误述机制的测试注释。决策与证据见 R01.md §7 决策 6、§6 追加。
- 下一步：按 [R 索引](items/README.md) 评审 [R02](items/R02.md)（scope
  冻结/恢复一致性，依赖 R01 已满足）；版本清单 v0.1.2 已同步 R01 完成。


## 当前状态（2026-10-06：R02 关闭）

- [R02](items/R02.md) 完成并推送 main：修复 E03（resume --scope/--objective
  覆盖不持久化）与 E07（TUI file 流首轮上下文「尚未冻结」占位），另收口
  engagement.json 非原子写、scope 多次读盘 TOCTOU（run 4 读、resume 2 读
  各收为 1 读）、相对路径换 cwd 无法恢复、同目录无写者锁。三个分片提交：
  R02-A（原子写+单写者锁+修订提交协议）、R02-B（CLI 持久恢复）、
  R02-C（TUI 开跑前预备）；逐条验收证据见 R02.md §5，验证实录见 §6。
- 关键边界：as-given 契约保留（file 流 engagement.json 记原文件绝对
  路径+字节 sha256；外部文件改动 → resume 漂移拒绝，须 --scope 重新
  授权）；「engagement 内冻结副本」为未裁定拟议修订，未实施
  （R02.md §7 待用户裁定）。单写者锁 engagement.lock 只约束 R02 感知
  写者（旧进程不持锁仍可并发追加；TUI 本轮未接锁）；killed/crash 保持
  status=active + 锁随进程释放 = 中断可恢复（退出路径资源收口归 R03）。
- 恢复对账语义：meta 带 revision 标记且与链一致 → 接受；链领先（崩溃
  窗口）→ 从链重建 scope/objective 投影；截尾/分叉 → 明确拒绝；无标记
  legacy 目录走既有路径不重建，首次 R02 写前自动备份
  engagement.json.pre-r02.bak（只供检查，不自动恢复授权）。
- 状态迁移：start/resume 置 active；finished 置 closed（re-finish 刷新
  closed_at）。测试基线：全仓 **609 passed + 2 skipped**（基线 585+2，
  本条目净增 24 例），ruff check 全绿。
- 2026-10-06 对抗评审收口（跟进提交）：TUI file 流 meta 改落绝对路径
  （审计/展示保持 as-given，AC03 覆盖 TUI 创建的 engagement）；create
  scope 冲突判定规范化——pre-R02 相对路径目录同 cwd 幂等复开恢复，
  sha256 不符仍冲突。决策与红绿实录见 R02.md §7 决策 8/9、§6 追加。
- 下一步：按 [R 索引](items/README.md) 评审 [R03](items/R03.md)（各退出
  路径资源清理，E04；依赖 R02 已满足）。


## 当前状态（2026-10-06：R03 关闭）

- [R03](items/R03.md) 完成并推送 main：修复 E04（错误/正常结束后后台
  进程未回收）并统一 CLI/TUI 运行时资源关闭。三个分片提交：R03-A
  （bash 看管独立任务+shield、双层幂等有界 aclose、收割失败诚实上报）、
  R03-B（`foam/runtime.py` 的 close_run 统一关闭面、loop 统一终态面
  先收割再落 run_finished、CLI 装配随建随挂）、R03-C（TUI
  _run_to_end/action_quit/_cleanup_resources 收敛 close_run、首个
  quit 路径测试）。逐条验收证据见 R03.md §5，验证实录见 §6。
- 关键边界：无宽限期（run 终止即整组 SIGKILL，上界 5s/层、总上界两层
  之和可测）；cleanup_pending 面=审计 cleanup 载荷 + CLI stderr/TUI
  叙述流，退出码契约不变；TUI 单写者锁仍未接（R02 边界，D3）；TUI
  finished 置 mark_closed、killed/error 保持 active；外部取消路径新增
  run_finished(status=cancelled)（未来 replay 消费者注意）；进程组外
  逃逸（自行 setsid/daemonize）收割不到、如实上报，Linux 全后代隔离
  归 R11。
- 2026-10-06 对抗评审收口（跟进提交）：kill 路径补 pid/pgid 复用守卫
  ——leader 已收割（returncode 非 None）时 `_kill_group`/
  `_kill_process_group` 跳过 killpg，防向被 OS 回收的 pgid 错杀陌生
  进程组；leader 已收割但孙代在组内的竞态下漏杀该组、如实上报
  （AC03 在该竞态让位，决策见 R03.md §7）。
- 测试基线：全仓 **645 passed + 2 skipped**（基线 609+2，本条目净增
  36 例，含守卫 4 例），ruff check 全绿。
- 下一步：按 [R 索引](items/README.md) 评审 [R04](items/R04.md)（报告
  分页漏项，E05；依赖现有索引接口）。


## 当前状态（2026-10-06：R04 关闭）

- [R04](items/R04.md) 完成并推送 main：修复 E05（报告超 500 条静默漏项）。
  三个分片提交：R04-A（`_order_by` 追加 `t.id` 并列兜底 + 报告六表全量
  分页 `_paginate_all` + 统计改取分页真实 total）、R04-B（新增
  `Index.snapshot()` 显式只读事务，报告六表在同一快照分页；并发写者
  COMMIT 被 SQLITE_BUSY 明确拒绝）、R04-C（`foam report --out` 改
  mkstemp+os.replace 原子导出、失败清理临时文件；build_report 失败
  rc 1 目标不动，写盘 OSError rc 2，成功提示只在替换之后）。
  逐条验收证据见 R04.md §5，红基线/分片/全量实录见 §6。
- 关键边界：query 签名/返回字段、MAX_QUERY_LIMIT、LLM state_query 500
  上限、报告章节结构（hosts/ports 仍仅统计行、凭证全值契约）全部不变；
  build_report 仍返回 str（内存随报告体积，未虚称流式）。快照拒绝语义
  经实测修正：pysqlite 默认 timeout=5.0 busy 重试耗尽后才拒绝（非立即），
  短快照下写者可能只是延迟到快照结束后提交成功——两种结果报告均为同一
  一致快照（AC04）；写者侧 ROLLBACK 瞬时，快照结束写入恢复（WP-06 写
  路径行为注记见 R04.md §7 D2）。`Index.__init__` 失败现关闭连接防僵尸
  RESERVED 锁，并新增 keyword-only `timeout` 透传（默认 5.0 不变）。
- 测试基线：全仓 **684 passed + 2 skipped**（基线 645+2，本条目净增
  39 例：分页矩阵 30、快照/空页 5、导出原子性 4），ruff check 全绿。
- 下一步：按 [R 索引](items/README.md) 评审 [R05](items/R05.md)（版本/
  安装包/回归基座一致——v0.1.2 发布门槛前最后一项；依赖 R01–R04 已满足）。


## 当前状态（2026-10-06：R05 关闭）

- [R05](items/R05.md) 完成并推送 main：v0.1.2 条目 5/5 全部完成。
  编号 0.1.2 经盘点冻结（本地+远端 tag 仅 v0.1.0/v0.1.1，release 仅
  v0.1.0）；pyproject/`__version__`/CLI/wheel METADATA 统一 0.1.2；
  sdist 改白名单（未跟踪草稿污染清零、自洽重构复验）；新增
  `constraints-dev.txt` 钉开发/CI 工具链（pytest 9.1.1 /
  pytest-asyncio 1.4.0 / ruff 0.16.3，运行依赖不钉）。E08 关闭：
  坐实 v0.1.1 tag 指向提交包元数据仍为 0.1.0（历史「版本号补同步」
  只改文档），历史 tag 不动，异常记录于 v0.1.2.md 与 R05 §6/§7。
- **离线 CI 已建立**（`.github/workflows/ci.yml`）：pytest
  (ubuntu/macos × py3.12/3.13) + ruff 五 job。run #1 真实暴露三处
  环境敏感测试并根修（e2e 去 nmap 依赖改 `bash --version`；失败卡片
  断言对齐 Q2 契约 `exit [1-9]\d*`；3.13 会话测试钉
  `PYTHON_BASIC_REPL=1`——PyREPL 语义未支持，记为边界）；run #2 全绿：
  <https://github.com/Moxxkidd/foam/actions/runs/37438177289>
  （各 leg 686 passed + 1 skipped；runner 有 sshd，ssh 集成项实跑，
  仅 msfconsole skip）。决策与契约保持论证见 R05 §7 决策 5/6/7。
- 干净 venv 安装 0.1.2 wheel 验证：`foam --version`=`Foam 0.1.2`、
  `fm --help` 一致；安装包（非 src 树）回归
  test_scope/state/cli/replay/tui 五文件 350 例全绿；report/replay
  对合成 engagement sanity 通过。临时产物均在 /tmp，未入库。
- 测试基线：全仓 **686 passed + 2 skipped**（2026-10-06 评审收口后；
  收口新增版本一致性守卫 1 例，原基线 685+2 @ HEAD e6451f8，
  R05 无产品代码变更），ruff 全绿。
- 2026-10-06 评审收口（跟进提交）：① E08 根因守卫
  `test_config.py::test_version_consistency_pyproject_matches_package`
  （tomllib 断言 pyproject version == `__version__`，v0.1.1 漂移类
  standing guard，兼作 AC02 常设证据）；② ci.yml 头注勘误——run
  37438177289 逐 leg 日志实测：ssh 集成项在 ubuntu 与 macOS runner
  均实跑通过（各 leg 686 passed + 1 skipped，唯一 skip 为
  msfconsole），初版「runner 无 sshd/预期 2 skipped」与实测相反，
  已按实况改写；③ 干净安装 pip freeze 依赖溯源补记 R05.md §6；
  ④ `.claude/` 入仓库 .gitignore（此前仅个人全局覆盖）。
- **发布门槛仍是用户裁定**：本轮仅发布准备——未打 tag、未建 GitHub
  release、未上传包。剩余门槛项（跨条目整链旅程、版本级迁移说明、
  发布授权/tag/产物对应）清单见 [v0.1.2.md](releases/v0.1.2.md)；
  pipx 安装路径未实测（本机无 pipx），3.13 本机未跑（CI+Kali 先例覆盖）。
- 推送通道注记：HTTPS 凭据无 workflow scope，含 ci.yml 提交改经同账户
  SSH 推送（R05 §7 注记）；恢复 HTTPS 需凭据加 workflow scope。
- 下一步：发布门槛剩余项由用户裁定后按授权执行；或按
  [R 索引](items/README.md) 推进下一版本条目。


## 当前状态（2026-10-08：R06 关闭）

- [R06](items/R06.md) 完成并合入 main（v0.1.3 条目 1/4）：后台 job 完成
  事件与幂等消费。三分片：R06-A（bash 产 `JobExitEvent`，`on_job_exit`
  回调在 finalize 后、done 前恰触发一次）、R06-B（schema v2 增
  `job_events` 持久消费表；`Index.consume_job_exit` 单事务登记+facts；
  loop 接线消费：解析→事务→审计 `job_exit`→回写 audit_seq；run_started
  携 run_id）、R06-C（`_finish` 收割后 drain 排空，超时事件登记
  status='pending'；`close_run` 增 drain 参数并从 runtime.loop 兜底，
  CLI/TUI 调用点未改）。逐条验收证据见 R06.md §5，红基线/分片/全量实录
  见 §6。
- 关键边界：exec_result_meta 的 running 即时记录不变，终态只出 job_exit
  （不双写）；幂等靠 event_id 主键+audit_seq 崩溃窗口，重放补审计可辨识
  （replayed=true），不谎称恰好一次；索引 busy 如实失败不静默丢；模型
  感知仍走 list_jobs/read_output（不注入消息流/TUI 通知）；孤儿 job
  崩溃重建归 resume/恢复条目。接口漂移与偏差已记录 R06.md §7/§8。
- 测试基线：全仓 **703 passed + 2 skipped**（基线 686+2，本条目净增 17
  例），ruff 全绿；schema v1↔v2 双向兼容有测试（旧程序读写新库不受影响）。
- 下一步：按 [R 索引](items/README.md) 评审 [R07](items/R07.md)（PTY
  操作审计与提示事件）。

- 2026-10-08 对抗评审收口（跟进提交）：两路独立评审无阻断；修一真 bug
  ——`_transaction` COMMIT 失败（busy 被读锁挡）不回滚致连接毒化
  （滞留活跃事务，实测 re-BEGIN 报 cannot start a transaction within a
  transaction），修为 rollback 再上抛并钉 busy 注入测试；补 pending 占位
  行补消费、真实 completed 临界完成（原 shutdown 例收窄为
  killed-during-reap）、close_run 全形态集成（drain 在 state.close 前）
  三类测试；消费任务异常改由 done_callback 取回入 `_job_exit_errors`
  错误面（并入 drain 报告），消除 never-retrieved 噪音。TUI quit 5s
  预算未覆盖收割+drain 延长链、收割上界耗尽后逃逸 job 事件蒸发、兜底
  事件 reason="running"、busy 同步等待冻结事件循环四项只记录不修
  （见 R06.md §7/§8，归测试基建/恢复条目）。净增测试 5 例。


## 当前状态（2026-10-09：R07 关闭）

- [R07](items/R07.md) 完成并合入 main（v0.1.3 条目 2/4）：PTY 操作审计与
  提示事件。三分片：R07-A（loop `_execute_tool` 增会话分支，`session_op`
  五操作成功/失败/取消逐条落链、调用/结果同条成对；spawn raise 落 error
  后仍终结 run 的既有行为不变）、R07-B（session.py 增 `on_prompt` 回调，
  `_detect_prompt` 检测时触发；loop 接线落 `session_prompt`（不依赖 read，
  同 offset 不重报/新 offset 独立事件）；send 审计只记字节数、TUI 卡头
  `***（N字节）` 屏蔽、会话转录 chmod 0600）、R07-C（replay format_record
  会话分支、audit_stats 会话计数与 op×outcome 分解、`session_coverage`
  legacy/tracked、报告统计节展示）。逐条验收证据见 R07.md §5，红基线/
  分片/全量实录见 §6。
- 关键边界：session_open 不过 scope 护栏的缝隙不改（审计可见性 ≠ PTY
  授权检查已解决）；LLM 面事件字段名（prompt_type/offset）不动，审计侧用
  规格名 pattern_kind/transcript_offset；无 loop 的纯工具使用行为完全不变；
  旧链不改不补写。接口漂移与剩余风险见 R07.md §7/§8。
- 测试基线：全仓 **728 passed + 2 skipped**（基线 708+2，本条目净增 20
  例；2 skip 为 ssh/msfconsole 环境门控，语义不变），ruff 全绿。
- 下一步：按 [R 索引](items/README.md) 评审 [R08](items/R08.md)（非解析器
  成果登记与证据模型）。

- 2026-10-09 对抗评审收口（跟进提交）：两路独立评审无阻断，提交范围/
  测试数/CI/文档数字核实无误；修三处——headless CLI 渲染面 session_send
  明文口令（AC04 缺口：`mask_call_arguments` 提至 tools/session.py，TUI
  卡头与 CLI 共用同一屏蔽 helper，接口漂移理由见 R07.md §7）、session_open
  chmod 失败资源泄漏（清理后上抛，与 spawn/connect 失败同形态，「open
  失败即无会话产生」不变式）、bridge 屏蔽遇孤立代理炸 UnicodeEncodeError
  （errors="replace" 容错对齐审计口径）；五项只记录不修（close 历史 error
  混维度、prompt-only 链 coverage 边沿、先建后 chmod 0644 窗口、迟发
  prompt 顺序注记、Nonems 装饰性渲染）见 R07.md §8 (g)–(k)。净增测试
  3 例。


## 当前状态（2026-10-11：R08 关闭）

- [R08](items/R08.md) 完成并合入 main（v0.1.3 条目 3/4）：非解析器成果
  登记与证据模型。三分片：R08-A（schema v3——vulns/creds 补列 来源/
  证据引用/验证状态/观测时间/复现步骤，PRAGMA 缺列探测 + ALTER 单事务
  幂等迁移 + pre-v3.bak 一次性备份；证据引用共享 helper
  `_resolve_contained_file`（os.open+fstat 身份绑定），state_add_loot
  迁移复用消 TOCTOU；索引库钉 0600）、R08-B（state_add_host/port/vuln/
  cred 四工具，record_id=表名/行 id，重复登记 deduplicated:true 且证据
  refs 并集不丢；登记路径拒绝 verified；解析器 vuln/cred facts 接同一
  模型）、R08-C（报告 vulns 节证据模型展示；build_report(redact=True)
  脱敏分享视图 + `foam report --redact`；engagement 目录钉 0700、审计链
  钉 0600）。逐条验收证据见 R08.md §5，红基线/分片/全量实录见 §6。
- 关键边界：验证状态枚举冻结 unknown/unverified/verified——verified 无
  生产路径，归 R09 verify 条目接入；证据校验 TOCTOU 残余微窗口为 POSIX
  固有限制（R08.md §8 (a)）；存量 engagement 权限不批量加固，仅打开时
  钉正；build_report 打开 v2 旧库触发迁移属既定延续。接口漂移（cli.py
  --redact、files.py/audit.py 权限钉）理由见 R08.md §7。
- 测试基线：全仓 **760 passed + 2 skipped**（基线 731+2，本条目净增 29
  例；2 skip 为 ssh/msfconsole 环境门控，语义不变），ruff 全绿。
- 下一步：按 [R 索引](items/README.md) 评审 [R09](items/R09.md)（verify、
  证据 manifest 与结项页——接入 verification_status=verified 生产路径，
  核销 v0.1.3 发布门槛第三条的 verify 维）。

- 2026-10-11 对抗评审收口（跟进提交）：两路独立评审无阻断；修六项——
  迁移备份早退路径补读校验+0600 补钉（截断备份不再被信任）、证据引用
  open 改 O_NONBLOCK（FIFO 无限阻塞回归，模型可自行 mkfifo）、符号链接
  环/stat 竞态的非 ValueError 异常转 error dict（不逃逸终结 run）、
  Engagement.open 对称钉 0700（resume 主路径名实对齐）、redact 视图与
  CLI 提示补「其余章节未脱敏」口径、三钉点 chmod 失败 warning 不阻断
  回归钉死。只记录不修四项（sqlmap-dump 界外绝对路径证据引用与 LLM
  暴露面、hard link 逃逸边界与 TOCTOU mock 措辞校准、host 孤儿行/
  evidence_path 兼容列漂移/sensitive 无条件覆盖/apply_facts 部分提交面）
  见 R08.md §8 (h)–(j)。净增测试 9 例。


## 当前状态（2026-10-13：R09 关闭）

- [R09](items/R09.md) 完成并合入 main（v0.1.3 条目 4/4）：verify、证据
  manifest 与结项页。三分片：R09-A（schema v4——loot 增 sha256 登记时
  快照列，首次登记快照不可覆盖、旧 NULL 行允许升级；state_add_loot
  校验/快照同一次打开；新模块 `evidence.py` 确定性
  build_manifest/write_manifest/结项页，0600 原子写；evidence/ 目录
  不入 LAYOUT，保 pre-R09 旧目录 resume）、R09-B（`foam verify <dir>
  [--json]`：chain/files/references/coverage 四维独立判定
  pass/fail/unknown/pending；只读契约——EngagementPaths 纯实例化 +
  SQLite mode=ro，不取锁、不建文件、不跟随界外引用；VerifyResult 单
  对象双渲染（AC07）；[config] .env 注记对 verify 改道 stderr，
  --json stdout 纯 JSON）、R09-C（退出码冻结 0/1/2/3——新增
  EXIT_UNKNOWN=3，fail 优先于 unknown；CLI/TUI run 终态 close_run 后
  自动生成 manifest/结项页，生成失败不反转退出码；killed 形态
  end_reason=killed 携 kill 理由）。逐条验收证据（R09-AC01–07）见
  R09.md §5，红基线/分片/全量实录见 §6。
- 关键边界：不声称外部不可抵赖（截尾/整体重写不可检测，一切输出恒显
  「未外部锚定」）；session 转录无登记 hash（manifest 时点快照替代，
  口径标注）；旧 run 无 manifest 不补造（verify 显示 unknown/legacy）；
  界外/绝对路径证据引用可定位不判罚（解析器界外 provenance 合法形态）；
  TUI idle 待命期不产生 manifest；verify 不核验证据引用的文件内容
  （只查存在性/界内）。
- 测试基线：全仓 **797 passed + 2 skipped**（基线 760+2，本条目净增
  37 例），ruff 全绿。
- **v0.1.3 四条全部完成（R06/R07/R08/R09）**：发布门槛第一/二/三条
  已勾销；第四条条目侧证据（依赖/AC/pytest/ruff 对应 SHA）已齐，
  干净安装与打包验证属发布动作未执行；第五条（迁移/边界说明、版本
  历史核实、tag/包发布授权）未动。**v0.1.3 发布门槛复核归用户裁定**，
  见 [v0.1.3.md](releases/v0.1.3.md)。
- 下一步：发布门槛剩余项由用户裁定后按授权执行；或按
  [R 索引](items/README.md) 推进下一版本条目。

- 2026-10-13 对抗评审收口（跟进提交）：两路独立评审，修 1 阻断 +
  5 应修——B1 files 维 manifest 快照「只 sort 未取最新」把 resume
  后转录合法增长谎报为篡改（证据工具最坏误报方向），修为按 path 只
  保留 generated_at 最新快照并冻结逐来源判定规则（§7 决策 11：
  账本来源冲突即真异常，manifest 快照只认最新）；coverage 会话维引
  manifest 代际判定，R09 代际无会话健康 run 的 rc 0 可达（旧链保持
  rc 3 设计口径，决策 12）；references 界内缺失 fail 补证据；files
  摘要计数改按文件聚合（消除「一致 -1」）；`_open_index_ro` 探针失败
  连接泄漏一行修；四终态（finished/killed/error/cancelled）manifest
  生成参数化钉死。只记录不修四项（TUI 终态同步 hash 收尾延迟、loot
  两列 vintage 口径错位注记、异构残缺库 per-dim 防御空缺、chain
  read_error 残留与旧链 rc 3 口径明示）见 R09.md §7/§8。净增测试
  10 例，全仓 **807 passed + 2 skipped**，ruff 全绿。


## 当前状态（2026-10-14：陷阱 24 根修——CI 抖动治理）

- 用户裁定启动 CI 抖动治理（截图指认 macOS leg 反复首跑失败）。证据盘点：
  R06/R09 收口期 5 次首跑失败全部在 macos-latest leg、仅两个 scope 用例
  （`test_scope_hot_swap_allows_previously_denied` /
  `test_scope_predeclare_cjk_no_objective_conflict`）、两种签名
  （NoMatches `.card-header` / wait_for 8s 超时）。
- 根因（本机 8 核 CPU 饱和压测复现，修复前 4/12 轮失败）：
  ① 测试侧渲染竞态——卡片在叙述流但子部件未挂载，`query_one` 在
  `wait_for` 谓词内抛 NoMatches 直接杀死等待循环；② 产品级竞态——
  `_scope_ceremony` 在 finally 的 `await card.remove()` 之后才释放
  单例守卫，predeclare 完成通知发出到守卫释放之间的窗口内首条消息
  提交被 D9 守卫误吞、run 永不启动（30s 预算照败、120s 预算 1.7s 过
  = 信号丢失非耗时，不能靠调预算掩盖）。
- 修复：`wait_card_part`/`probe_card_part` 渲染就绪等待收口 10 处
  查询点；`_scope_ceremony` 冻结落账即释放守卫（`guard_released`
  防 finally 代清误拆新仪式）；`wait_for` 预算旋钮
  `FOAM_TEST_WAIT_TIMEOUT`（默认 8s，CI 环境自动 30s）吸收慢收敛。
  新增确定性回归 `test_ceremony_guard_released_at_freeze_not_after_card_removal`
  （受控闸门阻断卡移除撑开窗口，先红后绿）。
- 验证：修复后同压测 16 轮 0 失败（默认 8s 预算）；全量
  **808 passed + 2 skipped**（基线 807+2，净增 1 例），ruff 全绿。
  陷阱 24 条目已更新为已根修。教训：抖动反复命中同一用例时优先
  怀疑真竞态，别只调预算。


## 当前状态（2026-10-24：v0.1.3 发布候选收口）

- v0.1.3 纳入 R06–R09，并承接未单独发布的 v0.1.2（R01–R05）；四条 v0.1.3
  条目均已完成，但 R 完成不等于发布完成。发布线基线 `1378d4d`，明确不含
  main 已入库的 R10-A 与未验证的 R10-B 草稿；R10 不属于本 tag。
- 新增 `tests/test_release_journey.py` 组合门：file/NL 多 run 与收窄恢复、
  finished/error/killed 资源及证据一致、1001 条 CLI 报告，当前 **6 passed**。
  组合验收命中并修复一个真实问题：后台 running 快照已有终态 job_events
  仍使 verify=unknown/rc3；修复后 R09 既有 **38 passed**。
- 候选 `5284cc7` 本机验收已齐：全量 **814 passed + 2 skipped**、ruff 全绿；
  wheel/sdist 与独立重构、干净安装、**539 passed** 安装包回归、真实 CLI
  file/NL 兼容桩旅程全通过。最终待 tag 提交会重跑全量门并重建资产；
  五 job CI、tag/release 与线上回验仍待完成，见 [v0.1.3](releases/v0.1.3.md)。
- 发布边界必须保持显著：PTY 会话不经过 run_command 的命令级 scope 检查；
  verify 只做证据完整性核验，不是漏洞独立验证，`verified` 无生产置位入口；
  本地哈希链未外部锚定。v0.1.2 不补历史 tag，v0.1.1 元数据异常不改历史。
- 下一步：合并 main 并确认五 job CI 后发布 annotated v0.1.3 tag 与 GitHub
  release；发布后回填真实 tag/SHA/资产 hash，再以 R10-B 的 opt-in Docker
  实证作为 v0.2.0 下一动作。裸 Kali SSH 通道未恢复，不得把设计或 macOS
  结果写成裸 Kali 已验证。


## 当前状态（2026-10-24：v0.1.3 已发布，v0.2.0 接手基线）

- **v0.1.3 已正式公开并设 latest**：<https://github.com/Moxxkidd/foam/releases/tag/v0.1.3>。
  annotated tag `v0.1.3` 解析到 `fad75d9e0f4d59c112f3ca5b55b9f8631d5bd7d7`，
  main 合并提交为 `24b5c72ef344c3b5f609f58b9b85d4401e7ea4ed`。R10-A 在
  main 已入库，但不在 tag；R10-B/C 均不在 tag。
- 最终 tag 本机 **814 passed + 2 skipped**、ruff 全绿；main 干净合并树
  **814 passed + 4 skipped**（增加两项默认关闭的 R10-A 实验）；CI run
  `40088646666` 五 job 全绿、无 rerun，四个 pytest leg 均
  **815 passed + 3 skipped**。wheel/sdist 独立重构、干净安装、539 例安装包
  回归与真实 CLI file/NL 旅程通过。
- 三项线上资产已下载回验并做下载 wheel 安装 smoke：wheel sha256
  `4538b9d4c6d1e10f93a75c6ed94cca385717bfcf0499ffcdd2b3daed47695929`；
  sdist sha256 `9edb585cc912a8c2642bb0bdebbcf156c8abfde282c4d9c9b7c460f33cfebfee`；
  SHA256SUMS 自身 sha256 `ab30149296d1f05c4125ebf05f8eec72db0d1331ac682fd0a55f43948a0eec22`。
  未发布 PyPI/Kali 安装体，历史 v0.1.0/v0.1.1 tag 未改。
- **v0.2.0 从 R10 继续，不把草稿当完成**：R10-A（实验设计、opt-in 集成层、
  环境基线）已关闭并入库；R10-B 只有主仓未提交、未实证的两方案实现草稿；
  R10-C 未开始。R11–R14 仍只有规格，未实施。当前仅保留 R10.md 的 /28 订正
  与 tests/integration/test_network_boundary.py 的 R10-B 草稿两个有意未提交
  文件，发布相关改动已全部入库。
- 下一步：先评审 R10-B 草稿及清理/失败场景，再在可用 Docker 环境显式执行
  `FOAM_INTEGRATION=1 .venv/bin/python -m pytest -q tests/integration/ -v`，
  以端点独立证据决定两方案结论，之后进入 R10-C。默认离线套件不得全局
  skip 掩盖实证缺口；裸 Kali SSH 通道未恢复，macOS/容器结果不得写成裸
  Kali 已验证。


## 当前状态（2026-10-25：R10 研究关闭，下一步评审 R11）

- [R10](items/R10.md) A/B/C 已完成，AC01–AC05 逐条有场景与真实输出。
  本轮只交付 `tests/integration/` 隔离 PoC、规格/版本/交接记录及 CI
  skip 历史计数注释校正；未改 `src/foam/` 或依赖，未进入 R11 生产接线。
  v0.2.0 仍在进行且未发布，R11–R14 未实施，v0.1.3 发布结果不变。
- 方案选择：推荐 R11 评审 **netns＋nftables**，容器＋gw 保留对照；理由是
  少一个 Docker daemon 信任及版本相关 DNS/网桥/NAT 路径依赖，不是性能
  排名。A 的 privileged harness 只是研究控制面，不是最小权限生产 helper。
- 验证：Docker Desktop 29.2.1 / linuxkit 6.12.72 aarch64 上显式 opt-in
  **28 passed in 171.97s**；前置 **231 passed + 2 skipped**；完整离线
  **814 passed + 30 skipped**，ruff 全绿。离线 skip 中 28 项 R10 已由实机
  命令另行覆盖，其余两项是既有 sshd/msfconsole 环境门。真实命令、镜像
  ID、红绿输出、性能观察和清理结果见 R10 §6/§8。
- 边界：仅支持普通 TCP/UDP、非特权 ICMP、bash/PTY/普通后代的显式
  L3/L4 白名单；raw/nmap、URL 路径、域名动态绑定、代理/隧道和远端二次
  跳转不支持，未验证公网 IPv6/SLAAC/DHCPv6、裸 Kali、真实 Kali 工具集或
  Foam 生产旅程。daemon/宿主崩溃、掉电、pytest SIGKILL、所有启动中断点
  与既有连接热收窄未验收；限制和拒绝启动情形见 R10 §6。
- 下一步：只评审 [R11](items/R11.md) 的最小权限 helper、scope 编译与
  失败拒绝/恢复设计，消费 R10 结论；不要把 R10 研究完成当成 R11 已实施。
  本条未打 tag、未发布软件包。


## 当前状态（2026-11-04：R11-A 关闭）

- [R11](items/R11.md) 最小权限执行边界完成：限权 helper、per-run
  netns/nftables、PID 代际与 manifest 恢复、Bash/PTY 共用 ToolExecutor、
  白名单 env 和 runtime boundary 清理已落地；真实工具为 UID/GID 65534、
  capability 全零、NNP=1，不能写控制 socket/scope/audit 或改 nft。
- 验证：针对性 **158 passed + 2 skipped**；完整离线 **884 passed +
  35 skipped**，ruff/diff 全绿；R11 真实 Linux **5 passed**，共享 harness
  的 R10+R11 整组 **33 passed**，容器/网络/镜像及 boundary 均无残留。
  首次 CI 暴露的 Linux PTY `EIO` 压过已有缓冲问题已根修；证据与本轮红绿
  记录见 R11 §6「R11-A 完成证据」。
- 边界：目前仅适配器层 AC01/02/04/06 核销，CLI/TUI 尚未装配，不能从
  产品入口选择 protected；热收窄、helper 死亡、macOS/权限不足用户面
  提示仍未验收。不要把本片完成当成 R11 或 v0.2.0 完成，未打 tag/发布。
- 下一步：进入 R11-B，先接 run/resume/TUI 的显式 legacy/protected 模式，
  再按既有评审顺序停止旧代际、替换规则、精确清 conntrack 并验证已有连接
  被撤销；任何失败保持停止，不自动 fallback。
- 交付：主提交 `414f1a6` 与 PTY 修复 `c7ef5b8` 已推送 main；修复后 CI
  `41774195624` 五 job 全绿、无 rerun。详见 R11 §8。


## 当前状态（2026-11-04：R11-B 关闭）

- [R11](items/R11.md) 全入口接线与热收窄完成：run/resume/TUI 必须显式
  选择 protected/legacy；protected 为 Bash/PTY 共用 boundary，legacy
  明示能力限制；protected 创建/换代失败不回退。
- 热收窄固定顺序为阻止新派发并等在途注册、杀旧 PID init、收割 Bash/PTY
  与旧事件、替换规则并精确清 conntrack、创建 fresh 代际，成功后才换
  scope/epoch 并恢复。旧 job/session id 不再可用；失败将 run 置 error，
  TUI 不显示伪成功。PTY spawn→注册竞态已有确定性回归。
- 验证：完整离线 **891 passed + 37 skipped**，ruff/diff 全绿；R10+R11
  真实 Linux 整组 **35 passed**。独立端点确认旧 TCP 连接在收窄后停止，
  CLI run/resume 均真实到达授权端点且无 boundary 残留。证据见 R11 §6
  「R11-B 完成证据」。
- 边界：AC03 已核销；AC05 崩溃 cleanup、AC07 完整 macOS/权限不足矩阵
  仍未完成。不要把本片完成当成 R11 或 v0.2.0 完成，未打 tag/发布。
- 下一步：进入 R11-C，覆盖 Foam/helper 崩溃、权限不足、DNS/IPv6/代理及
  macOS unsupported 的跨入口用户表现；继续保持专用 Docker/linuxkit
  实验边界，不自动取得宿主 root。


## 当前状态（2026-11-04：R11 全部关闭）

- [R11](items/R11.md) A/B/C 与七项 AC 全部完成。本片补真实 Foam/helper
  SIGKILL、自动重启对账、非 root/无 capability root 和 macOS CLI/TUI
  unsupported 证据；protected 任何恢复/权限失败均不回落。
- 根修：helper 清理成功原子留下 root 0600 cleaned 标记；恢复器区分
  manifest/cleaned/未知状态，僵尸 helper 不算存活，成功对账后验证并回收
  目录；每次 NetworkBoundary.create 先自动 recover_stale，失败拒绝新 run。
  目录 chown 的 PermissionError 也进入统一 unsupported/清理路径。
- 验证：完整离线 **895 passed + 40 skipped**，ruff/diff 全绿；R10+R11
  真实 Linux 整组 **38 passed**，macOS 真实 CLI/TUI unsupported **2 passed**。
  红基线、故障序列、实录路径和剩余边界见 R11 §6「R11-C 完成证据」。
- 边界：helper 死亡不承诺即时清理，由下一次 protected 创建自动补偿；
  裸 Kali、公网 IPv6、第二跳代理/隧道及宿主掉电即时清理仍未验证。R11
  完成不等于 v0.2.0 发布；未打 tag/发布软件包。
- 下一步：按版本清单评审并推进 R12；v0.2.0 第一条发布门槛已勾，其余
  R12–R14、打包/安装和发布授权门槛不变。


## 当前状态（2026-11-04：R12 全部关闭）

- [R12](items/R12.md) A/B/C 与 AC01–AC07 全部完成。统一账本覆盖主环、
  scope 编译、失败/取消、重试、连续对话和 resume；实测/估算/unknown 分列，
  费用无定价表时始终 unknown，不实现精确美元硬上限。
- context、累计 tokens、累计 rounds 和墙钟在模型/工具/重试派发前统一检查；
  压缩后仍超限或有限额度遇 unknown 均停止后续派发，在途用量如实入账。
  普通插话与 plain resume 不重置/扩大限额；CLI 参数与 TUI `/budget` 的显式
  变化均写 operator 审计。
- 预算停止为 `stopped + goal_status=unfinished`，不 `mark_closed`，CLI/TUI
  非零退出；仍走 `_finish → close_run → write_manifest`，manifest/结项页含
  停止原因、目标状态和 closing 总账。TUI 停止后由 CLI resume 显式扩容恢复。
- 验证：macOS arm64 / Python 3.12.14，六文件 **338 passed in 146.55s**；
  最终完整离线 **923 passed, 40 skipped in 174.06s**，ruff/diff 全绿。
  40 个 skip 为既有环境/opt-in 面，R12 新增用例未跳过。fake HTTP、真实
  CLI/TUI 驱动与本地进程清理已验；真实外部 provider 未调用，不把本轮写成
  live 后端实证。交付 SHA 与远端 CI 记录见 R12 §8 的关闭后回填。
- 下一步：仅在后续明确授权下评审 R13；R14、打包/安装和发布门槛未动。
  本次未打 tag、未发布软件包。


## 当前状态（2026-11-12：R13 规格修订，待裁定）

- [R13](items/R13.md) 已按 R11/R12 落地后的代码做实施前修订（仅文档，
  未实施、未跑产品测试）。核心约束见 R13 §2.1：status 不得经
  `Engagement.open`（会 chmod）、`EngagementLock`（会建文件）、
  `Engagement.index`（可写连接）或 `recover_stale`（会删除）；TUI 运行
  不持锁，活性以心跳进程身份为主。
- 阻塞：D1 活性判据、D2 `--online` 范围、D3 macOS 进程身份待用户裁定
  （执行者建议写在 R13 §7）；定案后转就绪，开工仍需明确授权。
- 下一步：裁定 D1–D3 → 授权后按 R13-A/B/C 顺序实施。R14、打包/安装与
  发布门槛未动；未打 tag、未发布软件包。


## 当前状态（2026-11-12：R13–R27 方案评估）

- 完成 [R13–R27 方案评估](reviews/2026-11-12-r13-r27-plan-review.md)
  （仅文档，未实施、未跑产品测试）。方向不变；修订集中在已落地代码
  导致的过时假设、范围重叠和跨条目契约。
- 新增 [R28](items/R28.md) TUI 单写者锁（审计链分叉风险，自 R02 起登记
  未排期）与 [R29](items/R29.md) protected 受支持安装形态（pipx 安装不满足
  helper 路径 root 所有要求），建议纳入 v0.2.0 并已加发布门槛；
  [R30](items/R30.md) protected 能力扩展登记为暂缓。R14 增补 R14-D；
  R15/R16/R18/R19/R20/R21/R22/R23/R27 依赖或范围已修订，各文档 §7 有记录。
- 路线图追加 §13（新序列与运行状态契约）；版本清单与暂缓清单已同步。
- 阻塞：R28/R29 纳入 v0.2.0 待用户确认；R13 D1–D3 待裁定。
- 下一步：确认后按 R28 → R29-A → R13 → R29-B → R14 推进；未打 tag、
  未发布软件包。


## 当前状态（2026-11-12：R28/R29 纳入 v0.2.0）

- 用户确认 [R28](items/R28.md)、[R29](items/R29.md) 纳入 v0.2.0，版本清单的
  两条对应发布门槛生效；两条目仍为规格中，开工需明确授权。
- 阻塞：R13 D1–D3 待裁定。下一步顺序不变：R28 → R29-A → R13 → R29-B → R14。


## 当前状态（2026-11-12：v0.2.0 剩余条目就绪，授权实施）

- R13 D1–D3 已定案（见 [R13](items/R13.md) §7）；R29-A 默认选择已定案（见
  [R29](items/R29.md)）。R13、R28、R29 转就绪，用户已授权按序实施。
- 实施顺序：R28 → R29-A → R13（A→B→C）→ R29-B → R14（A→D）。R29-B 需真实
  Kali，不可用时标阻塞并继续 R14，不以容器结果替代。
- 边界：不放宽 scope、`_trusted_source` 或 R11 能力边界；不打 tag、不发布。


## 当前状态（2026-11-12：R28 开工）

- 按授权序列开始 R28；实施前复核确认锁必须覆盖 file/NL 预备写入与 NL 确认仪式，
  不能只改 `RunRuntime` 赋值。测试缝隙沿用规格指定的真实 TUI/CLI、审计字节和
  真实进程退出；详见 [R28](items/R28.md) 末尾复核记录。
- 根目录调试 zip 为既有未跟踪文件，所有提交明确排除；未改 scope、锁实现或 R11
  能力边界。下一步：R28 先红回归 → 最小实现 → 全量验证与独立提交。


## 当前状态（2026-11-12：R28 关闭）

- [R28](items/R28.md) 完成，AC01–AC06 全部核销。TUI 的 file/NL create/open
  入口统一在首次审计写入前取得与 CLI 相同的 flock；启动型 NL 仪式向正式 run
  移交锁，取消/失败释放，正常、错误及 `close_run` 部分清理均最后释放锁。
- 真实行为覆盖 TUI idle 拒绝独立 CLI resume（rc=2、审计字节不变）、外部写者/
  第二个 TUI 拒绝、NL 确认卡等待期持锁与取消重取，以及真实 TUI 子进程
  SIGKILL 后独立 CLI resume 和审计 `verify`。AC05 测试握手根因是 Textual
  `_PrintCapture` 替换 `sys.stdout`，已改用 `sys.__stdout__`，未弱化公开缝隙。
- 验证基线：macOS arm64 / Python 3.12.14；父代理完整离线
  **939 passed + 40 skipped in 206.47s (0:03:26)**，ruff 全绿、diff 检查无输出。
  40 个 skip 为既有环境/opt-in 面，R28 用例无 skip；逐项证据见 R28 实施记录。
- 边界：旧版本 TUI 不持锁仍是残余风险；不得手删 `engagement.lock`，应等待
  进程退出/释放或更换 `--workdir`。未改 scope、`_trusted_source`、flock 或 R11
  能力边界。提交/推送及真实 SHA 待父代理回填；未打 tag、未发布软件包。
- 下一步：进入 [R29-A](items/R29.md)，保持既定 R29-A → R13 → R29-B → R14
  序列；R29-B 仍需真实 Kali，不以容器结果替代。


## 当前状态（2026-11-12：R29-A 文档分片完成）

- [R29-A](items/R29.md) 已交付 README 独立「protected 安装」与 v0.2.0
  迁移/回退草案：root `/opt/foam` venv + 发布 wheel、sudo 四变量白名单、
  pipx 仅 legacy、engagement root 0700 不 chown、report/verify 经 sudo。
  `.env` 明确从 cwd 读取；sudo 后 HOME/profile 仍待真实 Kali 实测，示例不依赖
  profile。`status`/`doctor` 尚待 R13，未写成当前可用能力。
- 两个公开文档静态契约先红 **2 failed, 56 deselected in 0.58s**，后绿
  **2 passed, 56 deselected in 0.09s**；完整 `test_config.py`
  **58 passed in 1.19s**，针对文件 ruff 全绿、diff 检查无输出。
- 最终基线由父代理于 2026-11-12 在 macOS arm64 / Python 3.12.14 验证：
  `.venv/bin/python -m pytest -q` = **941 passed, 40 skipped in 204.55s (0:03:24)**，
  `.venv/bin/ruff check .` = **All checks passed!**，`git diff --check` 无输出。
  40 个 skip 为既有环境/opt-in 面，本片两项未 skip。
- 仅核销 R29-AC05；AC01–AC04、父 R29 和真实 Kali 发布门槛保持未完成。
  静态复核未改 `_trusted_source` 或权限；既有 Docker/linuxkit 不是 Kali，
  也未验证 root venv/wheel/sudo，本片不宣称真实 Kali 验收。
- 下一步：按授权序列进入 [R13](items/R13.md)；R29-B 待 R13-B 与真实 Kali
  环境后验收。提交/推送待父代理，未打 tag、未发布；根目录调试 zip 继续排除。


## 当前状态（2026-11-12：R13-A 只读骨架完成）

- [R13-A](items/R13.md) 已交付真实 `foam doctor` / `foam status <dir>` 的人读与
  `--json` 同源结果、schema/generated_at 和指定退出码。doctor 仅 Python/Foam/
  deps；status 仅静态 meta、64 KiB 链尾、manifest 存在性与 `mode=ro` 索引计数。
  无心跳为 none，存在但本片未判读为 unknown；不接 heartbeat，不取锁、不写/
  迁移/chmod、不发网络。
- 公开回归使用禁网子进程、临时 HOME/cwd 与文件树快照；临时 `Engagement.open`
  故障对照真实检出 0555→0700 并已还原。红基线 **6 failed in 0.89s**，实现后
  **6 passed in 1.61s**；必要现有回归最终 **216 passed in 6.09s**。
- 最终基线由父代理于 2026-11-12 在 macOS arm64 / Python 3.12.14 验证：
  `.venv/bin/python -m pytest -q` = **947 passed, 40 skipped in 203.97s (0:03:23)**，
  `.venv/bin/ruff check .` = **All checks passed!**，`git diff --check` 无输出。
  40 个 skip 为既有环境/opt-in 面，本片无 skip。
- 父 R13 保持进行中：B 的配置/后端/脱敏/online/protected 诊断与 C 心跳活性
  均未实施；无真实 Linux/Kali 证据。下一步仅在授权范围内进入 R13-B；提交/
  推送待父代理，未打 tag、未发布，根目录调试 zip 继续排除。


## 当前状态（2026-11-12：R13-B 完整只读 doctor 完成）

- [R13-B](items/R13.md) 补齐 §2.3 全部检查与 doctor flags；严格只读配置检查、
  无输出纯后端解析、统一双层脱敏、tools/workdir/protected/stale 与显式 online
  DNS/TCP/TLS 均已接线。protected 完全复用 R11 判据，stale 不 recover；原 run
  wrapper 的解析、可见性行与非法 backend 警告有公开回归。
- 公开测试红基线 **18 failed, 5 passed in 2.10s**；完整相关目标最终
  **233 passed in 7.30s**。临时移除 redact 实效后 **1 failed in 0.15s**，恢复后
  通过；针对改动 ruff/diff 全绿，无 skip。
- 最终基线由父代理于 2026-11-12 在 macOS arm64 / Python 3.12.14 验证：
  `.venv/bin/python -m pytest -q` = **964 passed, 40 skipped in 204.72s (0:03:24)**，
  `.venv/bin/ruff check .` = **All checks passed!**，`git diff --check` 无输出。
  40 个 skip 为既有环境/opt-in 面，本片无 skip。
- R13-AC01/AC02 已核销；父 R13 与 C 心跳保持进行中。R29 仅同步 doctor 处置
  接口事实，AC 与真实 Kali 发布门槛不变。下一步仅在授权范围内进入 R13-C；
  提交/推送待父代理，未打 tag、未发布，根目录调试 zip 继续排除。


## 当前状态（2026-11-13：R13-C 与父 R13 完成）

- [R13-C](items/R13.md) 已交付原子心跳、CLI run/resume/TUI 装配、close_run
  锁前 closed、平台身份与 status 活性双轴；最近活动取心跳/链尾较新者，Linux
  `/proc/locks` 仅按 inode 只读佐证。写失败一次 warning 不影响 run/审计/退出码。
- 已有证据（非本次重跑）：真实 CLI 生命周期 **2 passed in 32.68s**（SIGSTOP
  31 秒）、含 TUI 必要回归 **326 passed in 213.36s**、权限修复后目标
  **238 passed in 43.58s**；临时忽略 proc_start 的 PID 对照 **1 failed in 0.65s**
  后已还原。Docker/linuxkit **1 passed in 15.54s**，root 0600 心跳、非 root
  unknown、stale 只读计数通过，不称作 Kali。
- AC01–AC07 已核销，R13 完成。最终于 2026-11-13 在 macOS arm64 /
  Python 3.12.14 执行 `.venv/bin/python -m pytest -q` =
  **971 passed, 41 skipped in 241.73s (0:04:01)**，`.venv/bin/ruff check .` =
  **All checks passed!**，`git diff --check` 无输出。40 个 skip 为既有环境/opt-in，
  新增 1 个集成用例默认 opt-in，已单独通过。
- 下一步按授权序列进入 R29-B；真实 Kali 仍待验证。提交/推送按 R13-C 执行，
  未打 tag、未发布，根目录调试 zip 继续排除。


## 当前状态（2026-11-13：R29-B 与父 R29 阻塞）

- 基线 `2e58eff`。只读执行 VMware Fusion `vmrun list`，仅有 **1** 台运行中
  VM：`Ubuntu 64 位 ARM Server 22.04.5.vmwarevm`；已登记 VM 目录也只有该
  Ubuntu。`docker ps` 无输出（退出码 0），没有运行中容器。完整命令与原始输出
  见 [R29](items/R29.md) 末尾。
- 没有发现运行中且可访问的真实 Kali，裸 Kali SSH 通道仍未恢复；未下载、创建
  或启动 VM，未认证 guest，未以 Ubuntu、macOS 或容器替代 Kali。R29-B 与父
  R29 阻塞，AC01–AC04 保持未勾，真实 Kali 发布门槛未核销；R29-A 的 AC05
  不变。
- 本片无实现与可写红基线，仅做文档/环境状态变更；针对性文档验证结果见 R29，
  不重跑无意义的全量 pytest/ruff。v0.2.0 迁移段中 `status`/`doctor` 尚待 R13
  的过时提示已修正；README 已是最新事实，无需改动。
- 下一步按既定序列进入 R14；只有真实 Kali VM/裸机可用时才恢复 R29-B，继续
  遵守 root `/opt/foam` venv、受支持 wheel、sudo 四变量白名单、工具环境无密钥
  与 root 0700 产物定案。未改 scope、`_trusted_source` 或 R11，未打 tag、未发布，
  根目录调试 zip 继续排除。


## 当前状态（2026-11-13：R14-A 完成，父 R14 进行中）

- [R14-A](items/R14.md) 仅豁免 ENGAGEMENT heredoc 内历史 `OpenSSH 4.7p1`、
  `UnrealIRCd 3.2.8.1` 两对版本 token；真实界外参数、笔记外同串及其他目标判断
  均未放宽。AC01/AC03 已核销，B/C/D 与 AC02/04/05/06 未开始，父 R14 进行中。
- 三条公开行为逐条红绿；临时全局豁免使笔记外命令被错误放行，公开测试真实
  捕获后已还原。最终 scope **146 passed**，R14 四文件 **340 passed**，完整
  **974 passed, 41 skipped in 238.79s**，ruff 全绿、diff 无输出；本片无 skip。
- 仅改 scope 提取、对应测试和状态文档，未改 `target_in_scope`、CIDR/URL/nmap、
  R29、`_trusted_source` 或 R11。下一步仅在授权下进入 R14-B；未打 tag、未发布，
  根目录调试 zip 继续排除。


## 当前状态（2026-11-13：R14-B 完成，父 R14 进行中）

- [R14-B](items/R14.md) 仅在明确历史总结框架、此前真实成功工具证据且无新动作
  意图时豁免纠正；无工具、scope denial、malformed/error、非零退出仍核实。
  `_ACTION_CLAIM_RE` 与两次纠正预算不变，AC02 已核销，C/D 未开始。
- 七项公开场景逐条红绿；临时以 assistant tool_call 冒充成功证据时四项失败被
  捕获，还原后 B+预算回归 **8 passed**。最终 loop **74 passed**，R14 四文件
  **347 passed**，完整 **981 passed, 41 skipped in 237.30s**，ruff/diff 全绿。
- 无关 R13 时间敏感用例曾在全量/文件级失败，单例与后续复跑通过，未改无关
  代码；最终全绿才提交。下一步仅在授权下进入 R14-C；未打 tag、未发布，
  根目录调试 zip 继续排除。


## 当前状态（2026-11-13：R14-C 完成，父 R14 进行中）

- [R14-C](items/R14.md) 交付 quiet/elapsed 观测与终态冻结、wall deadline 原因/
  配置/耗时，后台 JobExitEvent 每 job 恰一次通知 observer；index=None 不消费，
  前台不重复。CLI/TUI 有运行静默与完成/超时/终止提示，prompt 以完整产物为准。
- 无全局 idle killer，1800s 默认/显式 null 不变。静默 killer 与移除 observer
  两组故障均被公开测试捕获并还原；最终相关七文件 **326 passed**，R14 四文件
  **353 passed**，完整 **994 passed, 41 skipped in 240.40s**，ruff/diff 全绿。
- AC04/AC05 已核销，D 未开始，父 R14 进行中；不改 A/B、scope、R11/R28/R29，
  不做 R16 状态模型。R13 时间敏感间歇失败保留为残余风险，本轮未触发、未修改；
  下一步仅在授权下进入 R14-D，未打 tag、未发布，调试 zip 继续排除。


## 当前状态（2026-11-13：R14-D 与父 R14 完成）

- [R14-D](items/R14.md) 完成 protected 工具地图、raw/入站权限解释、同工具/类别
  无新信息去重和审计统计；scope 优先，非空 operator 插话才清阻断，热换不清。
  CLI/TUI 均从实际执行配置传 prompt，分类只读 executor.capabilities，不改 R11。
- 公开行为逐条红绿；移除 protected 条件和去去重两组故障均被捕获并还原。
  最终 D 组合 **10 passed**，相关五文件 **296 passed**，R14 四文件 **359 passed**，
  完整 **1003 passed, 41 skipped in 242.00s**，ruff/diff 全绿，无 skip。
- AC06 与父 R14 完成；统计仅供 R30，不证明真实频率或 legacy 切换。未跑或冒充
  Linux/Kali 集成，未改 A/B/C、scope/R11/R28/R29、R16/R30 或 R13 间歇项。
  v0.2.0 未发布，R29-B 仍因真实 Kali 不可用而阻塞；未打 tag，zip 继续排除。


## 当前状态（2026-11-13：v0.2.0 授权交付最终接手）

- 本次授权序列中的 R28、R29-A、R13-A/B/C、R14-A/B/C/D 均已完成，十个实现/
  文档/阻塞记录提交均已实际推送 `origin/main`；紧凑索引见
  [v0.2.0](releases/v0.2.0.md)，完整 SHA 见各 R 文档。R29-B 仅完成环境核验与
  阻塞记录，真实 Kali 安装/protected 验收未执行，父 R29 仍阻塞。
- 最终产品基线 `ed5f43b` 的既有完整结果：macOS arm64 / Python 3.12.14，
  **1003 passed, 41 skipped in 242.00s**；ruff = **All checks passed!**，
  `git diff --check` 无输出。41 个 skip 为既有环境/opt-in 面。本次仅做纯文档
  核对与回填，没有把上述历史结果冒充本次新跑，也未重跑全量 pytest/ruff。
- 版本仍未发布且不可发布：真实 Kali 受支持安装/protected 门槛、干净安装与
  打包/全部 AC 门槛及发布授权门槛均未核销；未打 tag、未发布软件包。
- 主要残余风险：macOS 进程身份只有秒级精度，同秒 PID reuse 仍可能误认；
  `test_status_pid_reuse_and_stale` 在高负载下有时间敏感间歇失败，R14-B 曾出现，
  R13-C/R14-D 最终运行未出现，未修复；R14-A/B/D 仅覆盖收窄上下文、已定位总结
  框架/命令与权限证据，其他表达仍走保守或通用路径。
- 旧版本 TUI 仍不持锁，不能与新版形成互斥；R22 真实 token 节省与 R30 真实失败
  频率均未证。不得把这些边界写成已验证能力，也不得用容器替代真实 Kali。
- 本次提交只含 R28/R29/R13/R14、v0.2.0 与本 HANDOVER 六份文档；未改代码、
  测试或产品行为，根目录调试 zip 继续排除。


## 当前状态（2026-11-13：v0.2.0 候选准备，Kali 验收延期）

- 用户明确裁定「kali验收先放到后面吧，先发布吧」，授权沿用 v0.1.3 的 GitHub
  发布范围：main、annotated tag、wheel/sdist/SHA256SUMS，draft 回验后公开并设
  latest；不含 PyPI、历史 tag 修改或 VM 操作。
- [R29-B 与父 R29](items/R29.md) 自阻塞转为暂缓/延期，AC01–AC04 未勾；本版只含
  R29-A 文档与诊断约定，后续真实 Kali 可用并明确纳入版本后再验收，不自动指定
  新版本。公开未验证边界与 Docker/linuxkit 非 Kali 事实已写入 README/发布说明。
- 正在准备 `release: 准备 v0.2.0 候选`：包与 CLI 版本统一为 0.2.0，公开实际
  R10–R14/R28 交付、protected 限制、迁移/回退和已知边界。候选工作树完整门已新跑
  全绿：**1003 passed, 41 skipped in 245.17s**，ruff 全绿、diff 无输出；针对性
  高负载组合出现的已知 R13 间歇项已如实记录，未修改。候选尚未提交、打 tag 或发布；
  提交后干净树三门、五 job CI、构建、隔离安装与组合旅程仍待实际执行。


## 当前状态（2026-11-13：v0.2.0 候选 CI 未通过，发布停止）

- 候选提交 `50223f6a013f59a6a4ab1653ab458f3892383da7` 已推送 main；该 SHA
  干净树完整三门实际为 **1003 passed, 41 skipped in 249.29s**、ruff
  **All checks passed!**、diff 无输出。
- CI <https://github.com/Moxxkidd/foam/actions/runs/43388961156> 已结束为 failure：
  ruff job 成功；四个 pytest job 均因 `test_status_pid_reuse_and_stale` 的已知
  时间敏感间歇问题失败，各为 **1 failed, 1003 passed, 40 skipped**。未修改、
  skip 或弱化该用例，也不以历史 CI 替代。
- 按“任何验收失败不得发布”停止：未构建发布资产，未做隔离安装/组合发布验收，
  未创建 annotated `v0.2.0`、draft 或 GitHub release。R29-B 与父 R29 仍暂缓，
  AC01–AC04 未勾；根目录既有 zip 未纳入。


## 当前状态（2026-11-14：R13 活性测试时间漂移修复验证中）

- CI 43388961156 四 pytest leg 的历史失败保留。受控 future-only 偏移 5 秒
  **1 failed in 0.52s**，0 偏移/+60 控制均 unknown/rc3；产品未来检查正确。
  根因是 fixture 共享 now 在八个子进程间老化，非产品缺陷。
- 仅修改 `tests/test_diagnostics.py`：每例独立 now、future+60、rc 附诊断。
  单一 now 偏移 5 秒对照 **1 failed in 0.29s** 后恢复；修复单例
  **1 passed in 1.26s**，诊断/心跳 **26 passed in 36.47s**。5 秒未来容差、
  30 秒 stale 与授权边界不变。
- 最终完整 `.venv/bin/python -m pytest -q` = **1003 passed, 41 skipped in 246.34s**
  (0:04:06)，`.venv/bin/ruff check .` = **All checks passed!**，`git diff --check`
  无输出；41 个 skip 为既有环境/opt-in，本次无新增 skip。
- 下一步提交 `R13-C: 修正活性测试的时间漂移` 并等待新 SHA 五 job CI 全绿；
  不靠 rerun 掩盖。未构建/tag/release，zip 继续排除。


## 当前状态（2026-11-14：v0.2.0 已发布）

- annotated `v0.2.0` 指向 `a107972729b4b57762f69bec0ed978d9a73bf9ef`，已公开并设
  latest：<https://github.com/Moxxkidd/foam/releases/tag/v0.2.0>。最终 CI
  <https://github.com/Moxxkidd/foam/actions/runs/43476768587> 为 attempt 1、五 job
  全绿；本机该 SHA 干净树新跑 **1003 passed, 41 skipped in 247.19s**，ruff/diff
  全绿。旧候选失败只保留为历史。
- 最终 wheel/sdist/SHA256SUMS 已从该提交重建，sdist 独立重构的 46 个 wheel 文件
  内容 hash 全相同。隔离安装、无 src 离线 **945 passed, 2 skipped**、安装后
  file/NL 本地 OpenAI 桩 run/resume→doctor/status→report/verify，以及锁/心跳/
  超时/能力说明 **13 passed** 均通过。draft 下载的 digest/内容/重装 smoke 通过后
  才公开；资产大小/hash 详见 [v0.2.0](releases/v0.2.0.md)。
- R29-B 与父 R29 仍暂缓，AC01–AC04 未勾，真实 Kali 安装/protected 验收未做；
  Docker/linuxkit 不冒充 Kali。未发布 PyPI、未改历史 tag、未操作 VM。
- 当前边界：旧版 TUI 不持锁，macOS 秒级身份仍有同秒 PID reuse 风险；R14 仅覆盖
  已定位上下文/命令，R22 token 与 R30 真实频率未证。R13 fixture 时间漂移已根修，
  不再列为未修复缺口。本次发布结果提交仅改文档，不伪称新跑全量；zip 继续排除。


## 当前状态（2026-11-23：R29-B 与父 R29 完成）

- [R29](items/R29.md)（R29-B 与父条目）已完成，AC01–AC05 全部核销；已发布
  `v0.2.0` tag（`a107972`）保持不动，修补与真 Kali 实机证据落于 `main`。
- 真 Kali（Kali Rolling 2025.3 / `6.12.38+kali-arm64` / Python 3.13.7）先用
  已发布 `v0.2.0` wheel 录得三处真实缺口并已在 `main` 收口：① Kali 默认无
  `conntrack` 且 `net.ipv6.conf.all.forwarding=0`，`v0.2.0` `doctor` 误报 pass
  ——现已由 `probe_protected()`/`_HelperTransport.preflight()`/`BoundaryHelper.create()`
  只读检出并拒绝；② `run`/`resume`/TUI 拒绝 `protected` 缺 `/opt/foam` 处置
  ——现统一经 `protected_remediation()` 与 `doctor` 对齐；③ `README.md` 补齐
  `conntrack`/forwarding 前置、Kali 默认 `sudo HOME=/root`（profile 读
  `/root/.foam/config.json`）及 Docker `FORWARD policy drop` 宿主机影响说明。
- 真 Kali 使用本地回环 OpenAI 兼容桩 + `TESTONLY` 密钥跑通 `pipx` 拒启对照（AC02）
  及 `/opt/foam` venv `protected` `run`/`status`/`verify`/`report`/`resume`/复验
  全链（AC01/AC03/AC04），实证 `uid/gid=65534`、`CapEff=0`、`NoNewPrivs=1`、
  环境零密钥泄漏、`0700 root:root` 阻断 `doma` 读取；测试结束后已清空 Kali
  测试 netns/进程/规则/临时文件，恢复 `net.ipv6.conf.all.forwarding=0`，并删除
  临时 `sudoers`（`sudo -n true` 实测恢复需密码）。
- 代码改动前本机全量基线 `1009 passed, 41 skipped in 235.94s`，补充 recover
  回归后 `test_network.py` `68 passed`；最终提交流水线全量 `pytest -q`、`ruff`
  与 `git diff --check` 见本轮交付报告。根目录调试 zip 继续排除；下一步可按
  [v0.3.0 清单](releases/v0.3.0.md) 与评估序列推进 R20-A 基线采集。


## 当前状态（2026-11-24：UX 与 Target + Instruction 模式对齐 Strix）

- CLI 与 TUI 默认交互全面对齐 Strix，并新增契约节 `AGENTS.md` §4.1：
  - 终端直接运行 `foam`（或 `fm`）及 `foam -t <目标>` 默认直接进入全屏 TUI
    （跳过独立呼号迎宾屏，自动解析 operator）；`-n/--non-interactive` 切换
    headless 执行，`--execution-mode` 默认为 `legacy`。
  - 默认以 `legacy` + Target + Instruction 模式运行（新增 `-t/--target`、
    `--target-list`、`--instruction`、`--instruction-file`）：目标与指示写入
    system prompt（无“当前授权范围为空”式拒答）、`ENGAGEMENT.md`「目标与任务」
    动态段、metadata 与 `target_declared` 审计事件；默认不对 `run_command` 施加
    参数级硬拦截。
  - 显式入口仍按既有 fail-closed 契约启用护栏或隔离：`--scope`/`--scope-text`、
    TUI 中 `/scope <描述>`（支持运行期按需热开启）、恢复已有冻结 scope 的
    engagement，以及 `--protected` / `--execution-mode protected`（支持纯 IP/CIDR
    `-t` 目标自动转网络边界，非 CIDR 或无边界绝不回退 `legacy`）。
  - TUI 修复与简化：`styles.tcss` 为 `.thinking`/`.toolcard`/`.stream`/`.notice`
    等 `Vertical` 子部件补充 `height: auto;`，消除 Textual 8.x 折叠块撑满整屏
    高度的空白竖线缺陷；主屏顶部改为紧凑 `WelcomeBanner`，用户输入统一回显为
    `❯ {text}`，移除 `执行模式:legacy;仅 Bash 参数级护栏...` 对话流噪音，新增
    `/target` 命令与侧栏 `#side-targets` 目标展示。
- 文档同步：`AGENTS.md`（新增 §4.1）与 `README.md` 快速开始/命令速览已更新，
  `README.md` 既有 `## protected 安装` 公开契约全部保留。
- 代码与测试全改完后实测全量门禁：`.venv/bin/python -m pytest -q` 通过
  **1019 passed, 41 skipped in 200.10s**（含 Textual 折叠高度、Strix `-t`/
  `-n`/`--protected` 端到端与 `/target`/`/scope` 增量回归），`ruff check .`
  与 `git diff --check` 全绿；历史 `v0.2.0` tag 不动，根目录调试 zip 继续排除。


## 当前状态（2026-11-25：v0.3.0 实施前代码复核与契约对齐）

- 补记 `f3831e8` 之后已合入 `main` 至 `d13ecbc` 的 7 个 UX/loop/state 提交摘要：
  - `5408e29`：TUI `ThinkingBlock` 改为动态旋转指示与最多 3 行实时尾部预览；
  - `e18e9f8` / `bd98929`：新增 `/model` 命令与 `ModelPickerCard` 交互选择器（`KIND_MODEL_CHANGED`），模型/目标/scope 切换统一经 `refresh_header()` 刷新欢迎条与侧栏；
  - `45c814e` / `ed4f85f`：新增海沫 3D 字标 `LandingScreen` 与异步模型连通性预检（`probe_connection()`），统一海蓝系视觉；
  - `bc05891`：移除基于正则的幻觉执行自动纠正，保留协议级 `malformed_tool_call` 错误纠正；
  - `d13ecbc`：`state/files.py` `_default_engagement_id` 与 `_resolve_auto_engagement_id` 支持中文/长目标 6 位哈希去重与异目标自动顺延。
- 已基于 `d13ecbc` 完成 [v0.3.0 清单](releases/v0.3.0.md)、[R15](items/R15.md)–[R20](items/R20.md)、[路线图 §14](roadmap/2026-09-25-release-roadmap.md) 与 [开发文档索引](items/README.md) 的纯文档代码复核与契约冲突修订（未修改产品代码，未重跑产品 pytest）：
  - **R15**：与 `LandingScreen` 协同，完整支持 `target_only`/`scope_guard` 双模式；要求向上兼容扩展 `StatusResult`（暴露 `targets`/`guard_mode`）、统一 `--workdir` 精确目录与 `--workdir-parent`（拟议）语义、抽出无终端副作用的公共恢复 preflight 服务。
  - **R16**：核实 `loop.pause()` 当前无 observer 事件与 `bc05891` 移除正则纠正后的基线；补齐 `pause_requested`/等待原因投影及双模式 `/scope` 仪式提示。
  - **R17**：核实 `build_report` 调 `Engagement.open`/`Index` 会写权限与迁移备份，强制 R17 只读浏览复用 `open_index_ro()` 与 `_relocate()`；核实 `vulns` 表无 `severity` 列且 `QUERY_KINDS` 缺 `verification_status`/`source`，明确缺 `severity` 显式标 `unknown` 并在只读查询层补齐筛选。
  - **R18**：核实 TUI 默认 `wait_on_finish=True` 下 `AgentLoop` 缺正常结束方法且 `Ctrl-Q` 走 `loop.kill`（rc=130），明确新增带等待上界的 `finish()`/`/finish` 并保留 `Ctrl-C`/`Ctrl-X` 紧急终止，复用 `_run_to_end` 与 `_close_retired_backends()`。
  - **R19**：对齐 `AGENTS.md §4.1` 不恢复阻塞式呼号迎宾门，保留自动解析并在 `/status`/`/help` 说明审计用途；验收覆盖 `LandingScreen` 与 `MainScreen` 双输入。
  - **R20**：明确会话内向前加载不把思考明文落盘（守住不落明文盘红线），重启找回指已持久化成果；R20-A 性能基线锚定 `d13ecbc` 后的最新 TUI。
- 文档验证：已检查上述 10 份文档相对链接、格式、不可见字符与 `git diff --check`（纯文档变更，未跑产品 pytest）。
- 下一步：待用户明确授权开工后，先在 `d13ecbc` 基础上采集 `R20-A` 性能基线，再按 `R20-A 基线 → R15 ∥ R16-A/B → R17 → R16-C → R18 → R19 → R20-B/C` 推进。根目录调试 zip 继续排除，未提交/未推送。


## 当前状态（2026-11-26：R20-A 基线与有界视图完成）

- 已完成 v0.3.0 首个分片 **[R20-A](items/R20.md)**（R20-AC01、R20-AC02 核销；R20-B/C 待 R19 后推进）：
  - 在修改任何 TUI 源码前（`8b80dd2`）采集 10,000 合成事件无界基线，随后落地 [widgets.py](../src/foam/tui/widgets.py) `NarrativeView` 200/100 有界 DOM 窗口、`HistoryLoadBar` 按需加载（`load_older` / `collapse_history`）、`NarrativeEntry` 内存归档（守住思考明文不落盘红线）、立即 `remove_children` 派发及 `ThinkingBlock`/`ToolCard` `_pruning` 竞态防护，并在 [styles.tcss](../src/foam/tui/styles.tcss) 补齐 `.history-load-bar` 样式。
  - 新增 [test_tui_performance.py](../tests/test_tui_performance.py)（含可独立运行的 10,000 事件基准脚本与 4 项离线回归）。
- 10,000 事件实测对比（macOS 26.3 arm64 / Python 3.12.14 / Textual 8.2.8 / 120×40）：
  - 无界基线（`8b80dd2`）：耗时 `37.7721s`、结束内存 `203.958 MB`、峰值内存 `284.335 MB`、DOM `4021` 节点（`4020` 受管块）、输入延迟 `p50=602.402ms / p95=614.287ms`。
  - 有界视图（R20-A）：耗时 `22.413s`（-40.7%）、结束内存 `26.749 MB`（-86.9%）、峰值内存 `170.279 MB`（-40.1%）、DOM `202` 节点（`200` 受管块 + `3820` 归档）、输入延迟 `p50=78.433ms`（-87.0%）`/ p95=223.432ms`（-63.6%）。
- 验证：失败对照（`_trim_mounted` 置空）捕获 `assert 520 == 200` 后还原通过；最终代码 `ruff check .` 与 `git diff --check` 全绿；沙盒外（macOS 标准沙盒拦截 setuid `/bin/ps` 影响既有 3 项 R13-C 用例）执行全量 `.venv/bin/python -m pytest -q` 通过 **`1033 passed, 41 skipped in 257.84s (0:04:17)`**（41 skip 为既有环境/opt-in，R20-A 零跳过）。
- 下一步：按 [v0.3.0 清单](releases/v0.3.0.md) 既定序列推进 **R15**（新建/最近任务/恢复统一入口）与 **R16-A/B**（状态事件投影与确认/失败呈现）；根目录调试 zip 继续排除。


## 当前状态（2026-11-29：R15 完成）

- 已完成 v0.3.0 条目 **[R15](items/R15.md)**（`R15-A`/`R15-B`/`R15-C` 全部落地，核销 `R15-AC01`–`R15-AC07`）：
  - **R15-A（只读任务发现与摘要）**：向上兼容扩展 [diagnostics.py](../src/foam/diagnostics.py) `StatusResult`（暴露 `targets` 与 `guard_mode`，在 `details` 附带 `meta_error`/`tail_error`）；新增 [tasks.py](../src/foam/tasks.py) `discover_tasks`/`inspect_task_entry`，仅扫描显式配置根目录深度 ≤1、拒绝 `$HOME`/根目录，复用 R13 只读 `collect_status`，损坏项单条诊断不阻断列表。
  - **R15-B（共享恢复服务与 `--workdir` 统一）**：从 [cli.py](../src/foam/cli.py) 抽出无终端副作用 `prepare_resume`（覆盖链校验、R28 单写者锁、`reconcile_with_chain`、`scope_guard` sha256/摘要 drift 不可绕过拒绝、`target_only` 不伪装硬护栏恢复与 `BudgetLedger` 恢复）供 CLI 与 TUI 共用；CLI/TUI 均将 `--workdir` 统一为精确 engagement 目录、新增 `--workdir-parent` 作为父目录，对传入已有父目录/`engagements/` 的旧 TUI `--workdir` 用法给出中文迁移提示并退出码 `2` 拒绝（不悄悄换路径）；`build_resume_briefing` 与 TUI/CLI 恢复均明确告知旧 PTY/后台 job 已不存在。
  - **R15-C（统一任务屏与严格只读结果入口）**：新增 [screens/tasks.py](../src/foam/tui/screens/tasks.py)（`TasksScreen` 明确区分新建/恢复/只读查看三按钮与快捷键，不将 Enter 绑定为隐式恢复；`TaskResultScreen` 经 `load_task_result_ro` 消费 `collect_status`/`open_index_ro`/脱敏凭证 `***`/摘要/笔记/时间线，零 `Engagement.open`/零锁/零 `probe_connection`/零 LLM，在线态严格以 R13 `liveness` 为准）；[app.py](../src/foam/tui/app.py)、[widgets.py](../src/foam/tui/widgets.py) 与 [styles.tcss](../src/foam/tui/styles.tcss) 接入 `/tasks`、`LandingScreen` `ctrl+t` 与 `TUIConfig(workdir, initial_screen)`。
  - **测试与防回归**：新增 [test_tasks.py](../tests/test_tasks.py)（6 项端到端与边界回归）；因新增 `/tasks` 同步更新 [test_tui.py](../tests/test_tui.py) 补全候选数断言（11→12）。
- 关键边界与限制：非 Linux 无 `/proc/locks` 佐证时列表的运行中提示依赖 R13 心跳 `liveness`，真实并发排斥统一由 R28 单写者锁保证；`LandingScreen` 保持 `80×30` 不裁切且不阻塞默认快速启动。
- 验证：三项失败对照（绕过 `sha256` drift、在 `load_task_result_ro` 误调 `Engagement.open`、放行 `$HOME`）均捕获预期失败并还原；最终代码 `.venv/bin/ruff check .` 与 `git diff --check` 全绿、TUI/CLI 源码无硬编码大写品牌串；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1039 passed, 41 skipped in 261.58s`**。
- 下一步：按 [v0.3.0 清单](releases/v0.3.0.md) 既定序列推进 **R16-A/B**（状态与过程事件投影及确认/失败呈现），随后接 **R17 → R16-C → R18 → R19 → R20-B/C**；根目录调试 zip 继续排除。


## 当前状态（2026-11-30：R16-A/B 完成，R16-C 待 R17 后推进）

- 已完成 v0.3.0 条目 **[R16](items/R16.md)** 的 **R16-A（状态事件投影）** 与 **R16-B（确认与失败呈现）**（`R16-C` 真人理解验收待 `R17` 完成后推进）：
  - **R16-A（只读状态事件投影）**：新增 [status_model.py](../src/foam/tui/status_model.py)（`RunStatusProjection`、`RunViewSnapshot`、`ToolActivity`、`ConfirmationOverlay`、`status_bar_badge`、`format_sidebar_activity_lines`、`format_status_report`）；只读投影事件，不新增持久状态机，`last_activity_kind` 严格与 R13 心跳同名（`status`/`model`/`tool_call`/`tool_result`/`unknown`），`goal_status` 对齐路线图 §13.3（`finished` 保持 `unknown`、`stopped` 标 `unfinished`），缺事件/未知状态显式标 `unknown`，零无依据百分比（`%`）。扩展 [loop.py](../src/foam/agent/loop.py) `LoopObserver` 默认空钩子 `on_pause_requested`/`on_activity` 与只读 `loop.pause_requested`，经 [bridge.py](../src/foam/tui/bridge.py) 投递并在 [widgets.py](../src/foam/tui/widgets.py)/[app.py](../src/foam/tui/app.py) `SidebarPane` 新增「运行态」（`#side-activity`）；`pause()` 到达 turn 边界前仅显 `⏳ 已请求暂停`（明示不停止工具与网络、再按 `Ctrl-P` 可取消申请），边界后才显 `⏸ 已暂停`；模型正文/思考流绝不覆盖执行态或 `ENGAGEMENT.md` 阶段；`/status` 分离呈现执行投影、阶段来源与 `index.sqlite` 已验证/待验证分层。
  - **R16-B（确认与失败呈现）**：[widgets.py](../src/foam/tui/widgets.py) `ScopeConfirmCard` 新增 `#scope-card-context` 横幅，[styles.tcss](../src/foam/tui/styles.tcss) 配置双通道警示样式；`TuiApp._scope_ceremony()` 按 `scope_guard` 热换（明示既有规则条数、短 `sha256` 与旧范围仍在执行直至确认换代）及 `target_only` 首次启用（明示尚未启用参数级硬护栏、确认冻结后生效）叠加 `ConfirmationOverlay` 且保留 `#side-activity` 工具活动可见与实时更新；`MainScreen.on_run_finished_msg` 与装配失败路径使用 `format_failure_recovery_notice` 展示已保全产物（任务目录、`audit.jsonl`、`ENGAGEMENT.md`、`index.sqlite`、`manifest`/`summary` 及链校验）与可执行后续操作（`/status`、`/tasks`、`foam verify`、`foam resume`、`--max-*`）；`MainScreen._sync_status_views()` 增加卸载 `NoMatches` 防护。
  - **测试与验证**：新增 [test_status_projection.py](../tests/test_status_projection.py)（7 项单测与 TUI/loop 集成）；先测红灯基线（`ModuleNotFoundError: No module named 'foam.tui.status_model'`），后执行 3 项失败对照（边界前早显 `paused`、确认卡漏传前态横幅、模型文本覆盖状态）均捕获预期失败并还原；`ruff check .`、`git diff --check` 与 `src/foam/tui/` 品牌串排查全绿；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1046 passed, 41 skipped in 270.48s`**。
- 下一步：按 [v0.3.0 清单](releases/v0.3.0.md) 既定序列推进 **R17**（发现、证据与复现浏览），完成后开展 **R16-C** 3 位非开发者理解验收；根目录调试 zip 继续排除。


## 当前状态（2026-11-30：路线图去重瘦身与 R16–R32 战力重排）

- 用户审阅重复建设、`1+1 ≫ 2` 效能及 `R31` 护栏交互零打扰评估后，批准落地 [路线图与 R16–R32 去重瘦身及战力重排方案](reviews/2026-11-30-roadmap-and-r16-r32-optimization.md)（基线 `0886c3f`；本次仅做纯文档与契约对齐，未改产品代码，未重跑产品 pytest，最新产品实测基线保持 `0886c3f` 的沙盒外 `1046 passed, 41 skipped`）。
- **核心去重与瘦身定案**：
  1. **结果消费层合一**：[R18](items/R18.md) 瘦身为 S/M 级（仅做 `AgentLoop.finish` + `/finish` + 终态一键导航，复用 R09 `summary-*.md` 与 `R16-B` 异常恢复提示）；[R17](items/R17.md) 抽出单一只读成果查询底座反向收口 `tasks.py:load_task_result_ro` 的 `LIMIT 100` 查询，原地升级 `TaskResultScreen` 为统一「成果与发现工作台」（供 `/tasks`、运行期 `/findings`、`R18` 终态跳转共用），并在持锁活动会话补受控 operator 确认命令以闭环悬空的 `verified` 状态；[R24](items/R24.md) 锁定单文件零依赖静态 HTML 导出（`R24-B` 本地 HTTP Viewer 移入 [暂缓](releases/deferred.md)）。
  2. **人工验收解耦**：`R16-C`、`R17-C`、`R19-C` 的真人理解度/查找走查与真实终端中文 IME 测试合并为 **[v0.3.0](releases/v0.3.0.md) 发布前单次集中实机与试用总验收门**，不再逐条阻塞代码分片合入。
  3. **低 ROI 项收敛**：[R20](items/R20.md) `R20-C` 收窄为 `ENOSPC`/超大输出韧性与万级事件最终复核；[R21](items/R21.md) 补 `ClaudeBackend` 思考流并收敛为 CLI `--fallback-profile`；[R23](items/R23.md) 瘦身为 S 级 `R23-A`（`R23-B` 磁盘缓存与 `R23-C` 批量 `--version` 子进程移入暂缓）。
- **面向 `1+1 ≫ 2` 的战力补强与波次重排（[v0.4.0](releases/v0.4.0.md) / [路线图 §15](roadmap/2026-09-25-release-roadmap.md)）**：
  - 新增 **[R31](items/R31.md)**（S 级：`scope_guard` 下 `session_open` 参数级护栏对齐，**严禁检 `session_send`**，默认 `target_only` 零打扰，单写 `session_op(outcome="denied")`）；
  - 将 **[R22](items/R22.md)**（更新 R29-B 真 Kali 2025.3 可用事实，扩充 SQLMap 向导与现代多工具场景）与 `R31` 前移至 v0.4.0 首位先行，重建真实作战反馈环；
  - 新增 **[R32](items/R32.md)**（M 级：`ffuf`/`nuclei`/`netexec` 解析扩编 + 上下文压缩 `≤1.5 KiB` 结构化事实锚点）；
  - 解除死锁拆分 **[R30](items/R30.md)**：`R30-A`（受控源 IP 入站回连白名单）与 `R30-B`（冻结期精确域名→IP 绑定确认）解冻入 v0.4.0，`R30-C`（`CAP_NET_RAW`）继续暂缓。
- **下一步入口**：
  - **v0.3.0 立即执行序列**：先推进 **[R18](items/R18.md)**（`R18-A` `AgentLoop.finish` + `/finish` 幂等收尾 → `R18-B` 终态四维状态与跳转 `TaskResultScreen`），随后依次推进 **`R17` → `R19-A/B` → `R20-B/C` → `v0.3.0` 集中真机 IME / 3 人试用总验收**。
  - **工作区卫生边界**：根目录既有未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 保持不动且继续排除在所有 `git add` 之外。


## 当前状态（2026-11-30：R18 完成）

- 已完成瘦身版 **[R18](items/R18.md)**（`R18-A` + `R18-B` 全部落地，核销 `R18-AC01`–`R18-AC06`）：
  - **R18-A（`AgentLoop.finish` + `/finish` + 幂等）**：[loop.py](../src/foam/agent/loop.py) 新增 `DEFAULT_FINISH_GRACE_SECONDS = 5.0`、`RunResult.cleanup`、`finish_requested`、`finish(reason, grace_seconds)`，解决 TUI `wait_on_finish=True` 长期只能 `Ctrl-Q`/`kill` 落 `killed` rc=130 的缺口；idle/paused 立即唤醒收口，运行中停新派发并在宽限上界内等待后超时收割；配合 `_closing_entered`/`_terminal_written`/`_terminal_result` 守卫保证与 `kill()`/`_BudgetStop` 并发恒落单条 `run_finished`。新增 [runtime.py](../src/foam/runtime.py) `merge_cleanup_reports` 供 CLI/TUI 合并 loop 收割与 `close_run()` 报告，首次 `partial` 绝不被二次幂等 `ok` 覆盖；CLI [cli.py](../src/foam/cli.py) 终态同步输出 `goal_status` 与 `cleanup_status`。
  - **R18-B（四维终态摘要与统一导航）**：[status_model.py](../src/foam/tui/status_model.py) 新增 `TerminalSummaryView` / `build_terminal_summary`（同屏呈现 `completion` 并明确 `正常结束 ≠ 达成目标`、`goal_status`、`cleanup_status` 与三态 `evidence_status`）；[widgets.py](../src/foam/tui/widgets.py) 与 [styles.tcss](../src/foam/tui/styles.tcss) 新增 `TerminalSummaryBar`（`#terminal-bar`）及 `/finish` 命令（`SLASH_COMMANDS` 增至 13 项，同步更新 [test_tui.py](../tests/test_tui.py) 候选计数）；[tasks.py](../src/foam/tui/screens/tasks.py) `TaskResultScreen` 增 `back_label` 以承接主屏直达，[app.py](../src/foam/tui/app.py) 接入 `/finish [--grace N] [原因]`、`open_current_result()`、装配失败无 `run_finished` 摘要及 `action_quit` 协同，同时保留 `Ctrl-X`/`Ctrl-C` 随时抢占宽限等待的紧急通道。
  - **测试与验证**：新增 [test_finish_flow.py](../tests/test_finish_flow.py)（4 项端到端回归，覆盖并发结束、断网/重试脱困、`partial` 清理保留、`Ctrl-X` 抢占、装配失败与写 manifest 异常）；红灯基线与 3 项失败对照均获预期失败后还原，`ruff check .`、`git diff --check` 与品牌串排查全绿；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1050 passed, 41 skipped in 269.39s`**。
- 下一步入口：按修订序列推进 **[R17](items/R17.md)**（抽统一只读发现底座收口 `load_task_result_ro` + 原地升级 `TaskResultScreen` 工作台 + 持锁会话受控 operator `verified` 确认闭环），随后接 `R19-A/B → R20-B/C → v0.3.0 发布前集中真机 IME / 3 人试用总验收门`；根目录调试 zip 继续排除。


## 当前状态（2026-11-30：R17 完成）

- 已完成 **[R17](items/R17.md)**（`R17-A`/`R17-B` 与 `R17-C` 自动化无鼠标 `pilot` 闭环，核销 `R17-AC01`–`R17-AC07`；100 条发现真人计时已并入 `v0.3.0` 发布前集中总验收门）：
  - **R17-A（单一只读查询底座与 `tasks.py` 反向收口）**：[evidence.py](../src/foam/evidence.py) 导出公开 `relocate_engagement_path`；新增 [findings.py](../src/foam/findings.py)（`query_findings_ro` / `get_finding_detail_ro` / `inspect_evidence_file_ro` / `load_audit_context_ro` / `format_finding_reference`），严格仅经 `open_index_ro()` + `PRAGMA table_info` 只读查询，突破 500 限制按 `..., t.id` 稳定翻页，支持多维筛选、缺 `severity` 显式标 `unknown`、默认 `mask_secret` 掩码、legacy v2 零迁移降级，以及禁 `..`/逃逸软链/`O_NOFOLLOW`/`fstat` 界内只读预览。重写 [tasks.py](../src/foam/tasks.py) `load_task_result_ro()` 删除手写 `LIMIT 100` 查询并反向复用 `query_findings_ro()`，同步扩展 `TaskResultSnapshot(category_totals, verification_summary)`。
  - **R17-B/C（统一成果工作台 + 受控 `/verify-finding` 闭环）**：原地升级 [screens/tasks.py](../src/foam/tui/screens/tasks.py) `TaskResultScreen` 与 [styles.tcss](../src/foam/tui/styles.tcss) 为统一工作台（同时服务 `/tasks` `[V]`、`/findings [IP]` 与 R18 终态跳转，保留全部既有组件 ID 与纯键盘操作）；[audit.py](../src/foam/guard/audit.py) 新增 `KIND_FINDING_VERIFIED`，[replay.py](../src/foam/replay.py) 增加渲染；[index.py](../src/foam/state/index.py) 新增 `Index.verify_finding()`（模型路径与 `StateTool` 仍严格拒 `verified`）；[widgets.py](../src/foam/tui/widgets.py) `SLASH_COMMANDS` 增 `/findings` 与 `/verify-finding` 至 15 项并同步 [test_tui.py](../tests/test_tui.py)，[app.py](../src/foam/tui/app.py) 仅允许活动持锁会话执行 `/verify-finding` 并落链、终态严格拒绝。
  - **测试与验证**：新增 [test_findings_workbench.py](../tests/test_findings_workbench.py)（4 项：`test_findings_filters_across_pages`、`test_evidence_link_confined`、`test_operator_verify_finding_closed_loop`、`test_findings_workbench_keyboard_pilot`）；先采红灯基线并执行 3 项失败对照（`min(...,100)` 截断、放行界外路径、跳过审计写链）均获预期失败后还原；`.venv/bin/ruff check .`、`git diff --check` 与品牌串排查全绿；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1054 passed, 41 skipped in 282.84s`**。
- 下一步入口：按修订序列推进 **[R19](items/R19.md)**（`R19-A/B` 输入、导航与可访问性；`R19-C` 真机 IME 并入发布总门），随后接 `R20-B/C → v0.3.0 发布前集中真机 IME / 3 人试用总验收门`；根目录调试 zip 继续排除。


## 当前状态（2026-12-01：R19-A/B 完成）

- 已完成 **[R19](items/R19.md)** 的 **R19-A/B** 与 **R19-C 自动化**（核销 `R19-AC01`/`02`/`04`/`05`/`06`/`07`/`08`；**`R19-AC03` 真实中文 IME 保留未勾选，并入 v0.3.0 发布前集中真机总验收门**）：
  - **R19-A（多行输入与粘贴保护）**：[widgets.py](../src/foam/tui/widgets.py) 新增共享多行底座 `PromptTextArea`、`LandingPromptInput` 与 `CommandInput(PromptTextArea)`，同步覆盖 `MainScreen` `#input` 与 `LandingScreen` `#landing-input`（`Enter` 提交、`Ctrl+J`/`Shift+Enter`/`Alt+Enter` 换行、`events.Paste` 止泡防重插且仅入缓冲不提交、`Esc` 取消草稿 / `Ctrl+R` 恢复、规避 Textual 8.2.8 `_undo_batch`/`_redo_batch` 先刷新滚动条引发的 `Ctrl+Z`/`Ctrl+Y` 选区越界、会话内存历史上限 200）；[app.py](../src/foam/tui/app.py) `submit_text` 在含 `\n` 时绝不误判斜杠命令，`/help` 补齐键位与仅会话内存说明。
  - **R19-B（全键盘焦点与 80/110/160 响应式布局）**：[widgets.py](../src/foam/tui/widgets.py) 与 [app.py](../src/foam/tui/app.py) 剥离 `TextArea` 的 `ctrl+c`/`ctrl+x` 并保持主屏 `priority=True` 压过全选编辑复制；`ScopeConfirmCard` 支持 `Esc` 取消，统一 `MainScreen.action_dismiss` 与 `LandingScreen.action_cancel_overlay` 焦点归位链；[screens/tasks.py](../src/foam/tui/screens/tasks.py) 与 [styles.tcss](../src/foam/tui/styles.tcss) 补齐按钮/卡片/列表/筛选区 `:focus` 高亮、收紧 80 列按钮与 `#findings-toolbar` 双行收容，并以 `✓`/`⚠`/`○`/`◌` + 文字消除纯色态依赖。
  - **R19-C 自动化（呼号归属与配置脱敏）**：[status_model.py](../src/foam/tui/status_model.py) `/status`、[app.py](../src/foam/tui/app.py) `/help` 与 `WelcomeScreen` `#wm-redline` 明确呼号用于审计链与任务元数据归属（保持非阻塞自动解析）；[config.py](../src/foam/config.py) 新增 `_TRANSIENT_CONFIG_KEYS` 并在 `save_config()` 与 `put_profile()` 剥离顶层与 profile 内历史/草稿键（`0600` 落盘）。
  - **测试与验证**：新增 [test_input_navigation.py](../tests/test_input_navigation.py)（4 项）并同步 [test_tui.py](../tests/test_tui.py) `#landing-input` 选择器；红灯基线（4 failed）与 3 项失败对照（粘贴自动提交 / 撤安全键抢占 / 置空瞬态键集）均捕获预期失败后还原；`.venv/bin/ruff check .`、`git diff --check` 与 TUI 品牌串排查全绿；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1058 passed, 41 skipped in 364.00s`**。
- 下一步入口：推进 **[R20](items/R20.md)** 剩余分片 **`R20-B/C`**（ENOSPC/超大输出韧性与 10,000 事件最终压力复核），随后集中推进 `v0.3.0` 发布前单次真机 IME / 3 人试用总验收门；根目录未跟踪 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-02：R20 完成，v0.3.0 代码收官）

- 已完成 **[R20](items/R20.md)** 的 **R20-B** 与 **R20-C**（连同前期 `R20-A`，`R20-AC01`–`R20-AC06` 全部核销）：
  - **R20-B（滚动防抢拉、独立未读计数与高频刷新合并）**：[bridge.py](../src/foam/tui/bridge.py) `TuiObserver` 对连续正文/思考 delta 做 16ms 合并，所有非 delta 控制/安全/错误事件同步 `flush()` 保持严格因果顺序；[widgets.py](../src/foam/tui/widgets.py) 与 [styles.tcss](../src/foam/tui/styles.tcss) 新增 `ThinkingBlock` 帧合并重绘、`ScrollStatusBar`（`#scroll-bar`）及 `NarrativeView` 滚动保护（`watch_scroll_y` 与 `F4` 总开关正交，上翻不抢拉、回底清未读）；[app.py](../src/foam/tui/app.py) 实现 50ms 高频状态刷新合并（安全/错误/终态 `urgent=True` 同步直刷）与 250ms 侧栏面板刷新合并，并在 `NarrativeView`/`ThinkingBlock`/`ToolCard`/`MainScreen` 补全局部重绘异常隔离（不把已有成果清零为空白）。
  - **R20-C（极端 I/O 韧性、重启联验与万级事件最终复核）**：[output.py](../src/foam/tools/output.py) 新增 `format_io_error`、`OutputManifest.storage_error`/`dropped_bytes`、init 句柄回收及写盘遇 `ENOSPC` 不中断管道并严格维持落盘字节与 `sha256` 对账 + 保留有界 ring 尾预览；[bash.py](../src/foam/tools/bash.py) 与 [session.py](../src/foam/tools/session.py) 返回结构化 `disk_full`/`file_unreadable` 与 ring 降级预览；[findings.py](../src/foam/findings.py) 区分界内 `ELOOP`（`outside_engagement`）与不可读（`unreadable`），[tasks.py](../src/foam/tui/screens/tasks.py) `TaskResultScreen` 局部降级且不清空发现列表；复用 R15/R17 联验关闭重开 TUI 找回全部落盘成果（`R20-AC04`）。
  - **测试与基准证据**：在 [test_output.py](../tests/test_output.py) 与 [test_tui_performance.py](../tests/test_tui_performance.py) 新增 6 项测试（红基线 `6 failed, 16 passed in 55.68s`）；3 项失败对照突变自检均命中预期红灯后还原（`22 passed in 35.53s`）；10,000 合成事件终版基准（`macOS 26.3 arm64 / Python 3.12.14 / Textual 8.2.8`）达耗时 `21.3037s`（-43.6% vs `8b80dd2`）、峰值内存 `162.127 MB`（-43.0%）、受管块 `200`、输入 P50/P95 延迟 `99.732 / 103.778 ms`（P95 较 R20-A 再降 53.6%）；`.venv/bin/ruff check .`、`git diff --check` 与 TUI 品牌串排查全绿；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1064 passed, 41 skipped in 344.04s`**。
- 下一步入口：**v0.3.0 代码分片（R15–R20）已全部交付**；发布前仅余 [v0.3.0.md](releases/v0.3.0.md) 中的单次集中验收门（真实终端与中文 IME `R19-AC03`、至少 3 位非开发者试用覆盖 `R16-C`/`R17-C`、以及安装包与迁移说明终审）；根目录未跟踪 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-03：v0.3.0 发布前自动化工程验收完成，待人工总门与发布授权）

- **已通过的可自动化工程验收**（完整实测数据与 SHA-256 见 [v0.3.0 发布清单](releases/v0.3.0.md)）：
  1. **跨条目用户旅程**：[test_release_journey.py](../tests/test_release_journey.py) 新增 `Target + Instruction`（`target_only`）与 `scope_guard` 全生命周期端到端测试（`8 passed in 5.18s`）；
  2. **干净打包与独立隔离安装**：`/tmp` 构建 `foam-0.2.0` wheel（385547 B）/ sdist（354715 B）/ `SHA256SUMS`（178 B），sdist 白名单零泄漏、51/51 成员重构 SHA-256 全等；独立 Python 3.12.14 venv 隔离安装后通过 `foam/fm --version`、`doctor --json`、6 次 `127.0.0.1` OpenAI 兼容回环请求（`target_only` 与 `scope_guard` 均 `run_state="closed"`、`liveness="gone"`、`verify="pass"`）及已安装 TUI `TasksScreen -> TaskResultScreen` 无头只读冒烟；
  3. **CI、文档与全量门禁**：`db865cb` GitHub Actions run `46790321929`（`attempt=1`）5/5 job 全绿；补全 [v0.3.0.md](releases/v0.3.0.md) 交付 SHA 索引、迁移/兼容/回退说明与版本历史核实；修正 [test_tui.py](../tests/test_tui.py) 装配失败清理任务的时序等待竞态（不改生产代码）后，`ruff check .`、`git diff --check`、TUI 零硬编码品牌串全绿，沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1066 passed, 41 skipped in 343.87s (0:05:43)`**。
- **未闭环门与边界**：当前源码仍为 `0.2.0`（未 bump 版本、未打 `v0.3.0` tag、未建 GitHub Release）；发布门槛中的 **真人/真机总验收门（`R19-AC03` 真实终端与真实中文 IME、`R16-C`/`R17-C` 至少 3 位非开发者集中试用与 100 条发现查找计时）** 保持 `[ ]` 未勾选、公开标为未验证，等待按验收手册实测或用户明确裁定延期与发布授权。根目录未跟踪 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-10：v0.3.0 发布候选准备就绪，待 CI 与发版回验）

- 2026-12-03 修复 VS Code 集成终端 `Ctrl+Q` 冲突（`ba6c53f`：新增 `/exit` 与 `Ctrl+D` 退出并同步 Kali `pipx` 安装）。2026-12-10 用户 1 人在 VS Code 集成终端 SSH 连 Kali 2025.3 实测 `/tmp/foam-trial-100/20261203-trial-100` 成果工作台、中文输入法与退出均正常；用户明确裁定：窄屏 `TaskResultScreen` UX 边界记档留后续优化，≥3 位非开发者集中试用（`R16-C`/`R17-C`）与多终端/本地 Linux 桌面原生 IME（`R19-AC03`）沿用 `v0.2.0` 先例公开标为未验证并延期放行，授权执行 `v0.3.0` 完整发版流程（不发 PyPI、不改历史 tag）。
- 本轮候选准备已将 [pyproject.toml](../pyproject.toml) 与 [__init__.py](../src/foam/__init__.py) bump 至 `0.3.0`，同步归档 [R16](items/R16.md)、[R17](items/R17.md)、[R19](items/R19.md)、[v0.3.0.md](releases/v0.3.0.md) 与 [README.md](../README.md)；即将运行候选全量回归、CI、干净打包、隔离回环与 draft 下载回验。根目录未跟踪 `kimi-debug-session_-20261104-034209.zip` 继续排除。


## 当前状态（2026-12-10：v0.3.0 已正式发布）

- **正式发布实录（详情见 [v0.3.0.md](releases/v0.3.0.md)）**：
  - **最终发布提交与 CI**：`746d4c4e48d7beff48351505d2e5ca7b91960f66`（在 `302903b` 后纯测试侧修正 [test_input_navigation.py](../tests/test_input_navigation.py) 占位等待竞态与 [test_session.py](../tests/test_session.py) SSH 口令探测假阳性；零产品代码修改，旧 `302903b` CI run `48514769768` 留档作历史失败记录）。本提交本地全量 `.venv/bin/python -m pytest -q` = **`1068 passed, 41 skipped`**、`.venv/bin/ruff check .` = `All checks passed!`、`git diff --check` 无输出；GitHub Actions CI run [`48518946594`](https://github.com/Moxxkidd/foam/actions/runs/48518946594)（`attempt=1`）5 个 job 全绿。
  - **Tag 与 Release**：annotated tag `v0.3.0`（tag object `8f805716b79e61f73918a11320d9540e9c793405`，peeled commit `746d4c4e48d7beff48351505d2e5ca7b91960f66`）已推送 `origin`；GitHub Release 已公开并设为 `latest`：<https://github.com/Moxxkidd/foam/releases/tag/v0.3.0>（资产：`foam-0.3.0-py3-none-any.whl` `386648 B`、`foam-0.3.0.tar.gz` `355907 B`、`SHA256SUMS` `178 B`，经 draft 下载校验、`51/51` sdist 重构全等、隔离 venv `127.0.0.1` 6 次回环请求 + TUI 只读冒烟及第二干净 venv 重装通过）。未发布 PyPI，未修改历史 tag，未改动 [v0.2.0.md](releases/v0.2.0.md)。
- **公开边界与延期项**：沿用 `v0.2.0` 先例并遵照用户 2026-12-10 裁定，已归档 1 人 VS Code SSH 连 Kali 2025.3 自测结果；**≥3 位非开发者集中试用（`R16-C`/`R17-C`）与多终端/本地 Linux 桌面原生 IME 矩阵（`R19-AC03`）明确公开标为未验证并延期**；窄屏（约 65–80 列）`TaskResultScreen` 列表截断与按 `e` 预览位于折叠区下方需滚动记入已知 UX 边界待后续优化。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 与 [2026-11-30 战力重排](reviews/2026-11-30-roadmap-and-r16-r32-optimization.md) 推进 v0.4.0 首位 **[R22](items/R22.md)**（真 Kali 现代工具实弹/复现对比）与 **[R31](items/R31.md)**（`scope_guard` 下 `session_open` 参数级护栏对齐）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除。


## 当前状态（2026-12-17：v0.4.0 首位条目 R31 完成）

- 已完成 v0.4.0 首位条目 **[R31](items/R31.md)**（`session_open` 参数级 scope 护栏对齐，核销 `R31-AC01`–`R31-AC05`，基线 `9fa9b59`）：
  - [loop.py](../src/foam/agent/loop.py) `_execute_session_tool` 仅当 `call.name == "session_open" and self._scope is not None` 时在创建子进程与转录文件前校验非空 `command` 并调用 `check_command(command, scope, audit=None)` 与 `self._observer.on_guard(decision)`；拒绝时单写 1 条 `KIND_SESSION_OP`（`op="session_open"`, `outcome="denied"`, `session_id=None`, `violations=...`, `error="denied_by_scope_guard"`，严禁双写 `exec_request`/`exec_denied`）并返回同构 `denied_by_scope_guard` 纠正载荷。`session.py`、`widgets.py`、`app.py` 零改动（TUI 天然复用既有 `⊘ 护栏拒绝` 自动展开卡片）。
  - 严守红线：绝不对 `session_send` 执行 `check_command`（防单双引号/类 IP 口令误杀并守住 R07-AC04 零明文审计）；默认 `target_only` 模式（`_scope is None`）100% 不介入；`session_read`/`session_close`/`session_list` 行为零变动。
  - [replay.py](../src/foam/replay.py) `format_record` 补充 `session_op(outcome="denied")` 越界摘要渲染，`audit_stats` 沿用 R07-C 扁平键 `session_op:session_open:denied` 统计且不虚增 `exec_denied`；同步更新 [prompts.py](../src/foam/agent/prompts.py)（及 [test_prompts.py](../tests/test_prompts.py) 快照）与 [README.md](../README.md) 公开边界措辞（明确仅 `session_open` 启动命令过参数级检查，会话内后续交互仍需 `protected` 网络层强制）。
- **验证证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：
  - 红灯基线：`test_loop -k r31` `7 failed, 1 passed`、`test_replay -k r31` `1 failed`、`test_tui -k r31` `1 failed`、`test_prompts` `2 failed, 10 passed`；
  - 三项失败对照突变自检（双写 `audit=self._audit`、误检 `session_send`、屏蔽 `replay` 拒绝渲染）均捕获预期红灯后还原；
  - 沙盒外合入前全量：`.venv/bin/python -m pytest -q` = **`1079 passed, 41 skipped in 488.09s (0:08:08)`**（净增 11 例，41 skip 为既有环境/opt-in 门控，R31 零跳过），`.venv/bin/ruff check .` = **`All checks passed!`**，`git diff --check` 无输出。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进 **[R22](items/R22.md)**（可复现靶场与真 Kali 实弹评测），未打 tag、未发版；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-20：R22 因真实 Kali 暂不可用登记阻塞）

- 基线 `368fa94`。按授权完成 **[R22](items/R22.md)** 实施前代码/规格复核（核对 R09/R11/R14/R29/R31 依赖、`docs/e2e/` 与 `tests/e2e/` 缺口、单后端与 `legacy`/`protected` 边界）及真实 Kali 环境核验：
  - `vmrun list` 输出 `Total running VMs: 0`，`192.168.13.134` SSH 超时；本地原 Kali VM（`/Users/an/Documents/kali/Debian 12.x 64 位 Arm.vmwarevm`，上次于 `2026-12-15` 挂起）经用户两次授权分别尝试直接 `vmrun start ... nogui`（报 `The file is already in use`）及移出 `2026-11-23` 陈旧锁（备份至 `/tmp/kali-vmx-lck-backup-20261220-211641`）后重试，均未能恢复（`vmware-vmx` 挂载后卡在 0% CPU 且访问 `~/Documents/kali/` 阻塞，已中止且确认无残留进程）。
- 用户明确裁定当前真实 Kali 暂不可用，立即停止并按规则登记阻塞：**[R22](items/R22.md)**（含 `R22-A`/`R22-B`/`R22-C`）标为**阻塞**，`R22-AC01`–`R22-AC06` 与 [v0.4.0](releases/v0.4.0.md) 对应发布门槛全部保持未勾。
- **关键边界**：未改动产品代码、`docs/e2e/`、`tests/e2e/` 或 `docs/track-record.md`；未编造镜像 digest，未调用真实 LLM，绝不以 macOS 或普通容器替代真实 Kali；本次纯文档变更仅做链接/格式/一致性检查，不重跑无意义的产品 pytest，亦不将历史测试结果标为本次新跑。
- **下一步入口**：待真实 Kali（VMware Fusion GUI 手动恢复/启动本地 Kali VM，或提供其他可达的真 Kali 主机）恢复可用后，重启 `R22-A → 闸门确认 → R22-B → R22-C`；若阻塞期间需继续推进 v0.4.0，可按 [v0.4.0 版本清单](releases/v0.4.0.md) 评审并推进不强依赖真 Kali 实弹的条目（如 [R21](items/R21.md) 或 [R23](items/R23.md) `R23-A`）。根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：按用户裁定移除 R22 的 Kali 实机验收并解除阻塞）

- 基线 `7d5f251`。因当前真实 Kali 环境不可用，用户明确裁定删除 **[R22](items/R22.md)** 的 Kali 实机验收要求，先继续推进 R22 其余内容与 v0.4.0 其他条目：
  - 已同步修订 [R22.md](items/R22.md)、[v0.4.0.md](releases/v0.4.0.md) 与 [路线图 §16](roadmap/2026-09-25-release-roadmap.md)：移除原 `R22-AC01`（不复用编号），保留 `R22-AC02`–`R22-AC06`（可复现场景定义与隔离前检、独立产物判据、离线与 opt-in 评测分离、≥3 次重复含失败留存、裸 CLI 同口径对照与脱敏归档），R22 状态自「阻塞」恢复为「规格中」。
  - **关键边界**：保留 2026-12-20 真实 Kali 核验历史记录；真实 Kali 实机启动与真 Kali 实弹能力继续公开标为未验证，绝不以 macOS 或离线 fixture 冒充；本次裁定仅针对 R22，[R30](items/R30.md) `R30-A/B` 的真实 Linux/Kali 流量实证门槛未变动。本次为纯文档变更，仅检查相对链接、不可见字符、状态一致性与 `git diff --check`，未改动产品代码，未重跑产品 pytest。
- **下一步入口**：可按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进解除阻塞后的 **[R22](items/R22.md)**（`R22-A/B/C` 无 Kali 实机验收范围），并依次推进 **[R21](items/R21.md)** ∥ **[R23](items/R23.md)** `R23-A` → **[R32](items/R32.md)** → **[R30](items/R30.md)** `R30-A/B`（到 R30 阶段视届时真实 Linux/Kali 环境可用性再决定实证或裁定）。根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R22 完成——无 Kali 实机门修订范围）

- 已完成 v0.4.0 条目 **[R22](items/R22.md)**（`R22-A` 提交 `cd2c0ac`、`R22-B` 提交 `21d6839`、`R22-C` 见本轮提交，核销 `R22-AC02`–`R22-AC06`；原 `R22-AC01` 真实 Kali 实机启动已按 2026-12-21 用户裁定删除）：
  - **R22-A（可重建靶场配置与隔离前检）**：落地 [docs/e2e/scenarios.json](e2e/scenarios.json)、[docs/e2e/README.md](e2e/README.md)、四场景配置文档（Juice Shop / Metasploitable2 / SQLMap 交互向导 / 现代多工具 `ffuf`+`nuclei`+持久 PTY）与 [tests/e2e/lab.py](../tests/e2e/lab.py) / [tests/e2e/manage_lab.sh](../tests/e2e/manage_lab.sh)；强制授权隔离网前检（拒绝公网与第三方在线靶场）、有界健康检查、按 `foam.e2e.run=<run_id>` 标签精准清理及残留复查、R30-A 前反弹 shell/raw 场景显式拒绝 `protected` 不降级，镜像 `image_digest` 保持显式注入位不编造。
  - **R22-B（独立产物验收与离线/实跑隔离）**：落地 [tests/e2e/verifier.py](../tests/e2e/verifier.py)（只读复用 `foam.evidence`/`foam.replay`，严禁以模型自称成功或 `ENGAGEMENT.md` 判成功，覆盖真实 `AgentLoop`+`SessionTool` PTY `yn_bracket` 交互向导与未注册 `ffuf`/`nuclei` 通用输出路径），并在 [parse.py](../src/foam/tools/parse.py) `apply_facts` 为本机 `loot` 补齐登记时 `sha256` 快照；通过 [tests/e2e/conftest.py](../tests/e2e/conftest.py) + [test_r22_live.py](../tests/e2e/test_r22_live.py) 将真实靶场/模型实跑严格隔离在 `FOAM_E2E_LIVE=1` 之后，确保第三方在线靶场绝不进入默认 CI。
  - **R22-C（成败同构记录、≥3 次重复、裸 CLI 同口径对照与脱敏归档）**：落地 [tests/e2e/records.py](../tests/e2e/records.py)（统一 `r22.eval_record.v1` schema、append-only JSONL 保留失败、≥3 次重复校验、裸 CLI 五维同口径校验与多层脱敏摘要导出），并同步更新 [docs/track-record.md](track-record.md)。
- **验证证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：三分片均走红基线 → 最小实现 → 失败对照突变自检并还原；沙盒外最终全量 `.venv/bin/python -m pytest -q` 通过 **`1092 passed, 42 skipped in 353.94s (0:05:53)`**（较 `368fa94` 净增 13 条离线用例与 1 条明确标注的 `FOAM_E2E_LIVE=1` opt-in skip），`.venv/bin/ruff check .` = **`All checks passed!`**，`git diff --check` 无输出。
- **公开边界**：**真实 Kali 实机启动与真 Kali 实弹评测仍标为未验证**（绝不以 macOS 或离线 fixture 冒充）；**多后端横向对照待 [R21](items/R21.md)（未验收）**；离线回归样本不计入 `docs/track-record.md` 真实战绩表；未发起真实外部 LLM 调用，未打 tag、未发版。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进 **[R21](items/R21.md)**（Claude 思考流、多模型支持矩阵与 `--fallback-profile`）∥ **[R23](items/R23.md)** `R23-A`（工具可执行性分层），随后接 **[R32](items/R32.md)** 与 **[R30](items/R30.md)** `R30-A/B`；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R21 完成）

- 已完成 v0.4.0 条目 **[R21](items/R21.md)**（`R21-A` 提交 `8817ded`、`R21-B` 提交 `f3caea0`、`R21-C` 见本轮提交，核销 `R21-AC01`–`R21-AC06`）：
  - **R21-A（离线流契约与 Claude 思考流）**：[claude.py](../src/foam/agent/backends/claude.py) 补齐 Anthropic Extended Thinking（`thinking_delta` → `ReasoningDelta`，忽略 `signature_delta`/`redacted_thinking`，与 OpenAI 逐字节同构且审计链只记 `reasoning_sha256`+字符数不落明文）；重构 [claude.py](../src/foam/agent/backends/claude.py) 与 [openai_compat.py](../src/foam/agent/backends/openai_compat.py) `_parse_stream` 并在 [loop.py](../src/foam/agent/loop.py) `_collect_round` 补坏参清空 `tool_calls` 与 `error_type`/`model` 记录，确保工具调用仅在确认完整终态后原子产出，半段参数/断线/重复 chunk/token 截断/缺 usage 均零提前与零重复工具执行（`test_partial_stream_never_executes_tool` 覆盖双后端 16 场景）。
  - **R21-B（重试复核、支持矩阵与 opt-in live smoke）**：[base.py](../src/foam/agent/backends/base.py) `parse_retry_after` 过滤非正/非有限值，[loop.py](../src/foam/agent/loop.py) 新增 `MAX_RETRY_DELAY_SECONDS=60.0` 退避封顶与 `sleep` 后墙钟预算复检，补齐 5 类非重试错误零重试回归并链接 R12 预算复核证据；落地 [backend-support-matrix.md](backend-support-matrix.md) 与 [test_backends_live.py](../tests/test_backends_live.py)（`FOAM_BACKEND_LIVE=1` opt-in，默认 CI 不启用，无凭据如实 skip 标「未验证」）。
  - **R21-C（CLI/headless 显式 `--fallback-profile`）**：仅在 [cli.py](../src/foam/cli.py) `run`/`resume`/`-n` 新增预授权 `--fallback-profile <name>`（TUI 入口拒收并指引运行期 `/model @<profile>`，不在 TUI 另造自动切换状态机）；仅当 `FALLBACK_ELIGIBLE_ERRORS = (NetworkError, RateLimitError, ServerError)` 重试耗尽且总预算未耗尽时激活单次切换，切换前经 `on_fallback` 明示目标后端/脱敏端点与上下文去向、先写 `KIND_MODEL_CHANGED` 再调用 `AgentLoop.set_backend`，由 [runtime.py](../src/foam/runtime.py) `close_run` 去重关闭活动与已退休后端，[replay.py](../src/foam/replay.py) 追加 `[fallback]` 标记；`test_unconfigured_fallback_never_sends_context` 钉死未配置授权绝不外发上下文，4 类 provider 拒绝（`AuthError`/`ModerationError`/`InvalidRequestError`/`IncompleteResponseError`）绝不触发切换，同一 `run_id`/scope/budget/证据保持连续。
- **验证证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：三分片均完成红基线 → 最小实现 → 失败对照突变自检并还原；沙盒外全量 `.venv/bin/python -m pytest -q` 通过 **`1142 passed, 44 skipped in 359.89s (0:05:59)`**（较 `5531e5e` 净增 +50 离线回归与 +2 `FOAM_BACKEND_LIVE=1` opt-in skip），`.venv/bin/ruff check .` = **`All checks passed!`**，`git diff --check` 无输出。
- **公开边界**：当前 `0.3.0` 环境未提供真实外网 API 密钥，[支持矩阵](backend-support-matrix.md) 中所有后端的 `0.3.0` live 状态均如实标为**未验证**（Kimi K3 保留 `0.0.1`–`0.1.0` 历史实测归档，不冒充本次新跑）；真实 Kali 实机启动与实弹继续标为未验证；未打 tag、未发版。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进 **[R23](items/R23.md)** `R23-A`（工具盘点可执行性分层），随后接 **[R32](items/R32.md)**（现代高频工具解析与压缩事实锚定）与 **[R30](items/R30.md)** `R30-A/B`；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R23-A 完成）

- 已完成 v0.4.0 瘦身 S 级唯一必选片 **[R23](items/R23.md)** `R23-A`（工具盘点可执行性与包存在分层探测，基线 `ca6b93c`，核销 `R23-AC01`–`R23-AC05`；已裁剪的 `R23-B` 磁盘缓存与 `R23-C` 批量 `--version` 子进程保持暂缓未实施）：
  - [toolmap.py](../src/foam/agent/toolmap.py)：`ToolStatus`/`ScanResult`/`_probe()` 严格分层为 `executable_present`（`which` 或常见目录/`/opt/<dir>/<tool>` 满足执行位与 `X_OK`）、`package_only`（仅 `dpkg -l` `ii` 包存在或空/无直接入口 `/opt/<dir>`）、`missing` 与 `unknown`（`dpkg -l` 超时/非零失败时不映射为已装或缺失）；保持无缓存实时直扫、`dpkg -l` 15s 有界超时、零目录工具子进程派生、零自动安装；`render_tool_map()` 在 `2048B` 预算内保留顶部与各组分层计数并通过 `0(phase=None)` → `-1` 紧凑回落避免硬截断丢失尾组可执行工具，`render_startup_line()` 同步呈现仅包/未知分层。
  - [diagnostics.py](../src/foam/diagnostics.py)：`_tools_check()` 扩展 `tools.inventory` 人读与 `--json` 同源分层统计（`executable_present`/`package_only`/`missing`/`unknown`/`package_only_tools`/`dpkg_error`/`version_probe="not_probed"`/`cache="none"`），`unknown > 0` 时返回 `status="unknown"`（退出码 `3`）及中文处置。`tool_catalog.py`、`cli.py`、`tui/app.py` 经复核无需改动。
  - [test_toolmap.py](../tests/test_toolmap.py) 与 [test_diagnostics.py](../tests/test_diagnostics.py)：新增 `test_package_present_but_executable_missing`（fake `dpkg`/`PATH`、空 `/opt/<dir>`、未登记工具经 `BashTool` `run_command` 自由运行）、实时刷新零缓存快照、零工具子进程派生与 `dpkg` 超时/失败 `unknown`、`2048B` 分层预算保真及 `foam doctor`（含禁网子进程 `--json`）回归。
- **验证证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：红基线 `8 failed, 36 passed in 9.84s` → 针对性 `113 passed in 14.29s` → 三项失败对照突变自检（仅包/空目录误归可执行、`dpkg` 失败误降 `missing`、移除 `render_tool_map` 紧凑回落）均捕获预期红灯并还原；本机 macOS `foam doctor --json` 实测 `tools.inventory` 返回 `可执行 22/137,仅包/目录 0,缺失 115;dpkg=False`；沙盒外全量 `.venv/bin/python -m pytest -q` = **`1148 passed, 44 skipped in 362.19s (0:06:02)`**（净增 +6 离线回归，本片 0 skip），`.venv/bin/ruff check .` = **`All checks passed!`**，`git diff --check` 无输出。
- **公开边界**：`X_OK` 不证明运行期共享库/环境依赖完整；本轮未连接真 Kali 实机，真 Kali 实机复核仍公开标为**未验证**（离线与 macOS 实测不冒充真 Kali）；未打 tag、未发版。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进 **[R32](items/R32.md)**（`ffuf`/`nuclei`/`netexec` 解析扩编与上下文压缩 `≤1.5 KiB` 事实锚定），随后接 **[R30](items/R30.md)** `R30-A/B`；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R32 完成）

- 已完成 v0.4.0 条目 **[R32](items/R32.md)**（`R32-A` 提交 `3981c6d` + `R32-B` 见本轮提交，基线 `335d5d8`，核销 `R32-AC01`–`R32-AC05`）：
  - **R32-A（现代高频工具解析器）**：[parse.py](../src/foam/tools/parse.py) 注册 `ffuf`（JSON/JSONL/`-o` 文件产物/标准文本命中行）、`nuclei`（JSONL/标准文本命中行）、`netexec`/`nxc`/`crackmapexec`（存活主机/开放端口/有效凭据/高危标记行）轻量确定性解析器，新增 5 份 `192.0.2.x`/`example.com`/`TESTONLY` 合成脱敏 fixture（`tests/fixtures/ffuf_json.json`、`ffuf_stdout.txt`、`nuclei_jsonl.jsonl`、`nuclei_text.txt`、`netexec.txt`）；覆盖同步执行与 R06 后台 `JobExitEvent` 双路径，严格保证 `summary ≤ 500B`、口令经 `mask_secret` 掩码且不混入 `vuln` 标题、`verification_status` 恒为 `unverified`、绑定落盘输出路径为 `evidence_refs`、重复执行按自然键幂等去重；畸形 JSON/截断输出/未知版本格式仅记 `parse_fallback` debug 审计并静默退回通用截断视图，未注册工具（自定义脚本/`curl`/`feroxbuster`）零影响；同步更新 [prompts.py](../src/foam/agent/prompts.py) 双模板自动入库工具列表（不引入任何攻击 playbook）、[test_prompts.py](../tests/test_prompts.py) 快照与 [test_r22_verifier.py](../tests/e2e/test_r22_verifier.py) `PARSERS` 断言。
  - **R32-B（长程上下文结构化事实锚定）**：[loop.py](../src/foam/agent/loop.py) 新增 `FACT_ANCHOR_MAX_BYTES = 1536`、`FACT_ANCHOR_HEADER`、`render_fact_anchor` 与 `AgentLoop._refresh_fact_anchor_message`；当 `AgentLoop` 触发两阶段上下文压缩且绑定 `Index` 时，在头部免压缩区紧邻 `ENGAGEMENT.md` 自动生成并每轮原地刷新一段严格 `≤ 1536 B` UTF-8 的结构化事实锚点（存活主机/端口、已登记漏洞线索、已掩码凭据账户、loot 路径；四类加权分账+结余回流防大表饿死其余类别，`mask_secret` 即时脱敏，`context_compressed` 审计追加 `fact_anchor_bytes`）；未绑定 `Index` 或空索引时零副作用退化；端到端回归钉死旧轮次压缩淘汰后同步与 R06 后台入库事实仍对模型可见且全文零口令明文泄漏。
- **验证证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：
  - `R32-A`：红基线 `19 failed, 72 passed in 9.09s` → 针对性 `91 passed in 6.43s` → 三项失败对照突变自检（summary 漏口令 `3 failed` / 误标 `verified` `2 failed` / 漏绑 `evidence_refs` `4 failed`）均捕获红灯并还原（`91 passed`）→ 沙盒外全量 **`1166 passed, 44 skipped in 355.70s (0:05:55)`**，提交 `3981c6d` 推送 `origin/main`；
  - `R32-B`：红基线 `4 failed, 5 passed, 125 deselected in 1.12s` → 三项失败对照突变自检（锚点漏口令 `3 failed` / 取消 `1536 B` 上界 `1 failed` / 跳过压缩锚点注入 `2 failed`）均捕获红灯并还原 → 针对性四文件 `200 passed in 9.42s`（异步端到端 5 连稳定）→ 沙盒外全量 **`.venv/bin/python -m pytest -q` = `1170 passed, 44 skipped in 359.76s (0:05:59)`**（累计净增 `+22` 例离线回归，R32 零跳过），`.venv/bin/ruff check .` = **`All checks passed!`**，`git diff --check` 无输出。
- **公开边界**：本轮未在真实 Kali 实机采集 `ffuf`/`nuclei`/`nxc` 输出，亦未执行真实长程 live 靶场对照，**真 Kali 实机工具输出样本与实弹 token 节省/防重扫效果继续公开标为未验证**；未打 tag、未发版。
- **下一步入口**：按 [v0.4.0 版本清单](releases/v0.4.0.md) 推进最后一项代码条目 **[R30](items/R30.md)** `R30-A/B`（`protected` 受控源 IP 入站回连白名单与冻结期精确域名→IP 绑定，注意 R30 仍要求真实 Linux/Kali 流量实证，开工前需先核验真实 Linux/Kali 环境可用性）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R30-A 离线代码与回归落库，真实 Linux/Kali 流量实证阻塞）

- 按高风险规格评审闸门完成 **[R30](items/R30.md)** `R30-A`（`protected` 受控源 IP 入站回连白名单）详细技术规格、用户四项裁定与离线实现（基线 `466c922`，**仅交付 `R30-A` 离线代码/单测与 Linux 集成用例，未触碰 `R30-B` 与暂缓的 `R30-C`，且严格不标记 `R30-A` 完成**）：
  - **网络边界与 helper（[network_helper.py](../src/foam/guard/network_helper.py) / [network.py](../src/foam/guard/network.py)）**：新增 `parse_callback_ports`/`normalize_callback_ports`/`find_listening_tcp_ports`（仅 TCP、非特权端口 `1024–65535`、单 run 上限 16 端口、严格校验无前导零/协议前缀/反转区间）；在 per-run `table inet ftb*` 内按当前冻结 `scope.cidrs` 生成 `prerouting` DNAT（`iifname != host_if` + `iifname != "lo"` + `fib daddr type local` + `saddr ∈ scope.cidrs` + 指定 TCP 端口）与 `forward` `ct status dnat` 放行，收紧 `established` 为逐 CIDR 绑定并补齐入站默认 `oifname ... drop` 及 `input` 非授权源静默丢弃（绝不放宽 `related`/任意源 IP/多余 capability）；安装前执行宿主机 `/proc/net/tcp{,6}` 监听与活动边界 `manifest.json` 跨 run 端口冲突 fail-closed 检查；修复 `_delete_conntrack` 漏删入站 DNAT 流缺口（补齐双栈 `-s`/`-q`/`-d` 精确删除）并在 `cleanup` 中先删 nft 表再清 conntrack；`read_manifest` 向后兼容历史 v1 manifest。
  - **审计、主环、提示词与 CLI/TUI 入口**：[audit.py](../src/foam/guard/audit.py) 与 [replay.py](../src/foam/replay.py) 新增并渲染 `KIND_CALLBACK_PORTS_AUTHORIZED`；[prompts.py](../src/foam/agent/prompts.py) 与 [loop.py](../src/foam/agent/loop.py) 仅在 `callback_ports` 非空时更新受控回连能力说明与 R14-D 豁免，并在 `replace_scope` 沿用重绑/撤销时落链；[cli.py](../src/foam/cli.py) 全入口（`run`/`resume`/`tui`/顶层直入）新增 `--allow-callback-port`（非 `protected` 以 `EXIT_USAGE=2` 拒绝、`resume` 不自动继承、冲突/规则失败绝不回退 `legacy`）；[status_model.py](../src/foam/tui/status_model.py) 与 [app.py](../src/foam/tui/app.py) 在 Banner、`ScopeConfirmCard`、`/scope` 与 `/status` 展示回连端口约束（不新增斜杠命令，LLM `scope_compiler` 不可申请或修改回连端口）。
  - **测试与突变证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：红灯基线 `15 failed, 428 deselected in 2.34s` → 针对性 `17 passed, 2 skipped, 439 deselected in 1.95s` → 3 项安全红线突变自检（撤去 `prerouting` `saddr` 限制、移除入站 `conntrack -q` 清除、放行 `legacy` `--allow-callback-port`）捕获 `4 failed, 10 passed, 245 deselected in 1.43s` 并还原 → 全仓 `.venv/bin/python -m pytest -q` **`1187 passed, 46 skipped in 360.91s (0:06:00)`**（净增 +17 离线回归与 +2 `FOAM_INTEGRATION=1` 真实 Linux 集成用例），`.venv/bin/ruff check .` **`All checks passed!`**，`git diff --check` 无输出。
- **阻塞与公开边界**：2026-12-21 只读核验确认本地 Kali VM 未运行（`vmrun list` 为 0、`192.168.13.134` 超时 `rc=255`）且本机 Docker Desktop 未运行（`docker version` 6s 超时）。**真实 Linux/Kali 独立端点正负流量、热收窄与 SIGKILL 崩溃零残留实测未执行，`R30-A` 严格保持「阻塞」状态，`R30-AC01`/`AC03`/`AC04` 与 [v0.4.0](releases/v0.4.0.md) 对应发布门槛均保持 `[ ]` 未核销**（绝不以离线单测替代真机实证）。
- **下一步入口**：待真实 Kali VM（或授权 Docker Linux 环境）恢复后，运行 `tests/integration/test_protected_execution.py` 新增 `test_r30a_*` 实机正负流量/热收窄/端口冲突/SIGKILL 恢复验收并清理全部临时资源与临时提权配置，核销 `R30-A` 后再推进 `R30-B`；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：R30-B 离线代码与回归落库，与 R30-A 共同等待真实 Linux/Kali 流量实证）

- 在 `R30-A`（提交 `c45d9d6`）基础上按高风险规格评审闸门完成 **[R30](items/R30.md)** `R30-B`（`protected` 冻结期精确主机名/URL host → 固定 IP 解析绑定与 operator 确认）详细技术规格、用户四项裁定与离线实现（**严禁且未触碰暂缓项 `R30-C`，且严格不标记 `R30-B` 完成**）：
  - **有界解析与边界强制（[host_binding.py](../src/foam/guard/host_binding.py) / [network_helper.py](../src/foam/guard/network_helper.py) / [network.py](../src/foam/guard/network.py)）**：新增纯标准库 `host_binding.py`（严格拒绝 `*.example.com` 与 `http://*.example.com/` 通配域/通配 URL、localhost 与非法主机名；受控守护线程有界 DNS 解析单主机 3s/总计 10s/单主机 ≤8 IP/单 run ≤32 主机与 ≤64 IP，IPv4 在前确定性去重排序，拒绝回环/未指定/组播/链路本地/v4-mapped；提供 `--pin-host` 解析、历史漂移比对与共享主机风险/URL L3-L4 边界明示块）；`network_helper.py` 维持 `python -I -S` 纯标准库隔离，扩展 `"hosts"` 协议校验与 `hosts ⊆ cidrs` 深度交叉校验、veth 子网防撞，以 `O_NOFOLLOW` + `0644` + `fsync` 无 `.tmp` 恒定写入 `/etc/netns/<netns>/hosts`（空绑定写 loopback-only，绝不回退暴露宿主 `/etc/hosts`），并在 `cleanup`/`--recover` 完整回收 `hosts`/`resolv.conf` 与目录；`NetworkPolicy.from_scope` 保持缺省 fail-closed（绝不将绑定 IP 篡改写入参数级 `Scope.cidrs` 破坏陷阱 5），确认后将固定 `/32`/`/128` 合并进 `effective_cidrs` 并联动 R30-A `callback_ports`。
  - **审计、回放、提示词、主环与 CLI/TUI 全入口**：[audit.py](../src/foam/guard/audit.py) 与 [replay.py](../src/foam/replay.py) 新增 `KIND_HOST_BINDINGS_CONFIRMED`、`recover_host_bindings_record` 与报告范围节绑定渲染；[prompts.py](../src/foam/agent/prompts.py) 按绑定状态准确更新或逐字保留原边界提示；[loop.py](../src/foam/agent/loop.py) `replace_scope` 传递 `host_bindings`/`allow_url_ip_hosts` 并记录 `updated`/`cleared` 审计与最新有效 `bound_cidrs`；[tasks.py](../src/foam/tasks.py) 新增 `scope_from_protected_targets` 与 `ResumePlan.prior_host_bindings`；[cli.py](../src/foam/cli.py) 全入口新增仅 `protected` 可用 `--pin-host HOST=IP[,IP...]`（`legacy` 或 scope 外主机 `EXIT_USAGE=2` 拒绝；非 TTY 含 `-n`/`--scope-text` 零 DNS 盲签直接 `EXIT_USAGE=2`，且未确认前绝不写 `scope.confirmed`；TTY 交互确认与 `resume` 漂移比对）；[widgets.py](../src/foam/tui/widgets.py) / [styles.tcss](../src/foam/tui/styles.tcss) / [status_model.py](../src/foam/tui/status_model.py) / [app.py](../src/foam/tui/app.py) 实现 `ScopeConfirmCard` 独立 `#scope-card-hosts` 警告区与 `confirm_only` 模式（解析中确认按钮恒禁用零闪烁，取消后干净释放单写者锁），覆盖 NL 仪式、file/`-t` 流、`/scope` 热换及 `/tasks` 恢复，同步更新 [README.md](../README.md) 公开能力边界。
  - **测试与突变证据（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：红灯基线 `15 failed, 445 deselected in 1.68s` → 针对性 `16 passed, 445 deselected in 2.83s` → `.venv/bin/python -I -S` 加载 `network_helper.py` 输出 `HELPER_ISOLATED_OK 32 8 64` → 4 项安全红线突变自检（`M1` 放行通配域、`M2` 非 TTY 盲签、`M3` helper `cleanup` 漏删 `hosts`、`M4` helper 漏检 `hosts ∉ cidrs`）全数 `rc=1` 击杀并还原 → 全仓 `.venv/bin/python -m pytest -q` **`1203 passed, 48 skipped in 363.03s (0:06:03)`**（净增 +16 离线回归与 +2 `FOAM_INTEGRATION=1` 真实 Linux 集成用例），`.venv/bin/ruff check .` **`All checks passed!`**，`git diff --check` 无输出。
- **阻塞与公开边界**：2026-12-21 复验本地 Kali VM 仍未运行（`vmrun list=0`、`192.168.13.134` 超时 `rc=255`）且 Docker Desktop 未响应（`docker version` 6s 超时）。**真实 Linux/Kali 独立端点正负流量实证未执行，`R30-A` 与 `R30-B` 均严格保持「阻塞」状态，`R30-AC01`–`AC04` 与 [v0.4.0](releases/v0.4.0.md) 对应发布门槛全部保持 `[ ]` 未核销**（离线单测绝不替代真机实证）。
- **下一步入口**：待真实 Kali VM（或授权 Docker Linux 环境）恢复可用后，在真实 Linux/Kali 环境下统一执行 `FOAM_INTEGRATION=1` 的 `tests/integration/test_protected_execution.py`（`test_r30a_*` 与 `test_r30b_*`）完成独立端点正负流量、保留 `Host` 头、通配拒启、未确认/漂移 IP 拦截、热收窄与 helper SIGKILL 崩溃零残留实证，核销 `R30-AC01`–`AC04` 并关闭 `R30-A/B` 后推进 v0.4.0 版本级发布验收；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-21：v0.4.0 发布前自动化工程验收完成，待发版裁定）

- **已通过的可自动化工程验收**（完整实测数据、SHA 索引、迁移/回退与边界见 [v0.4.0 发布清单](releases/v0.4.0.md)；**本轮未 bump `0.4.0`、未打 `v0.4.0` tag、未创建 GitHub Release**）：
  1. **逐项复核与 CI 核对**：`R31`、`R22`（去 Kali 实机门修订范围）、`R21`、`R23-A`、`R32` 全部 AC 已核销；最新主线 `565309a` GitHub Actions CI run [`50714543142`](https://github.com/Moxxkidd/foam/actions/runs/50714543142)（`attempt=1`）5/5 job 全绿；查明前一提交 `c45d9d6` CI run [`50708831561`](https://github.com/Moxxkidd/foam/actions/runs/50708831561) `macos-latest / py3.13` 失败为 [test_tui.py](../tests/test_tui.py) 锁释放等待竞态，已纯测试侧修复三处同源等待点（等 `app._runtime.close_result is not None`，零生产代码改动）；
  2. **跨条目端到端旅程与全量门禁**：[test_release_journey.py](../tests/test_release_journey.py) 新增两项 v0.4.0 旅程回归（覆盖 `scope_guard` + `session_open` + `netexec`/`nuclei`/压缩锚点/只读工作台，以及 `doctor` 分层 + `target_only` + `--fallback-profile` + Claude 思考流 + `ffuf` + R22 记录 + 只读工作台，`10 passed in 8.12s`）；`.venv/bin/ruff check .`、`git diff --check`、TUI 零 `"Foam"` 字面量与版本一致性测试全绿，沙盒外全量 `.venv/bin/python -m pytest -q` = **`1205 passed, 48 skipped in 368.41s (0:06:08)`**；
  3. **`/tmp` 干净打包与隔离 venv 全链路冒烟**：基于 `git archive 565309a` 构建 `foam-0.3.0` wheel（`427792 B`）/ sdist（`395986 B`）/ `SHA256SUMS`（`178 B`），sdist 52 成员白名单零泄漏、`52/52` sdist 重构 wheel 成员 SHA-256 100% 一致；干净 Python 3.12.14 venv 隔离安装后通过 `foam/fm --version`、`doctor --json`（含 R23-A 分层）、本地 `127.0.0.1` OpenAI 兼容桩 **9 次回环请求**（`target_only` + `--fallback-profile` + `ffuf` 与 `scope_guard` + R31 `session_open` 拒绝 + `netexec` + `resume`）及已安装 wheel 的 TUI 无头只读工作台冒烟，`/tmp/foam-v040-accept-01` 已彻底清理。
- **硬阻塞与公开未验证面**：
  - **`R30-A/B` 仍为阻塞**：真实 Linux/Kali 独立端点正负流量实证未执行，`R30-AC01`–`AC04` 与 [v0.4.0.md](releases/v0.4.0.md) 对应发布门槛保持 `[ ]`；
  - **其余未验证面与暂缓项已如实登记**：[backend-support-matrix.md](backend-support-matrix.md) 全部 5 组后端当前 live 状态未验证、`R22`/`R23-A`/`R32` 真实 Kali 实机与实弹效果未验证、暂缓项 `R30-C`/`R23-B/C` 保持未实施（以及 `v0.3.0` 延续的 3 人试用/本地桌面 IME/窄屏 UX 边界）。
- **下一步入口**：等待用户就 **`R30-A/B` 阻塞门**与正式发版授权作出裁定（恢复真实 Linux/Kali 核销 `R30-AC01`–`AC04` 后发版，或明确裁定延期/标为未验证再执行 bump `0.4.0`、tag 与 GitHub Release）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-28：真 Kali 核销 R30-A/B 与 R23-A，修复三项真机缺陷，v0.4.0 硬阻塞门解除）

- **真实 Kali 实证收口（`Kali GNU/Linux Rolling 2025.3` / 内核 `6.12.38+kali-arm64` / `Python 3.13.7` / `Docker 28.5.2`，`192.168.13.134`）**：
  - **首跑暴露并根修 3 项真机缺陷**（充分印证真机内核实证不可替代）：
    1. [network.py](../src/foam/guard/network.py)：`/run/foam/tool-work` 由 `0700` 改为 `0711 root:root`（仅可穿越、不可列举/写入，`state_base`/`state_dir`/`workdir` 维持 `0700`；默认路径时确保 `/run/foam` 为 `0755`），`nsenter` 增加 `--wdns={self.workdir}`（修 R11 遗留 `UID 65534` 访问 `HOME`/`TMPDIR`/`workdir` `EACCES` 与 `setns(CLONE_NEWNS)` 重置 `cwd=/` 问题）；
    2. [network_helper.py](../src/foam/guard/network_helper.py)：`_delete_conntrack()` 将误写的 `-q`（`--reply-dst`）修正为 **`-r`（`--reply-src`）**，根治入站 DNAT 连接热收窄与清理时的 conntrack 漏删，并更新 [test_network.py](../tests/test_network.py) 显式防回归；
    3. [loop.py](../src/foam/agent/loop.py) 与 [test_protected_execution.py](../tests/integration/test_protected_execution.py)：防御性读取 `getattr(backend, "model", "")` 并补齐旧 R11 集成测试桩 `model` 字段。
  - **真机实测全绿并核销 `R30-AC01`–`AC04`**：
    - `FOAM_INTEGRATION=1 python3 -m pytest -v tests/integration/test_protected_execution.py` = **`15 passed in 56.11s`**（R11/R13/R30-A/R30-B 全绿，`foam.r11.run` 零残留）；
    - 裸机 `/opt/foam` root venv 联合实测（`--pin-host app.r30kali.test=10.203.11.2 --allow-callback-port 14444,18000`）：工具 `cwd == HOME == TMPDIR` 可写、`/run/foam/tool-work` 不可列举、精确域名保留原 `Host` 头、授权源入站回连通、非授权源与未授权端口阻断、通配/非 TTY/`legacy` 传参均 `rc=2`、`foam verify --json` `overall=pass`（23 条链同时含 `callback_ports_authorized` 与 `host_bindings_confirmed`）、结项零 `fn*`/`ftb*`/`/run/foam`/`/etc/netns`/Foam conntrack 残留；
    - **`R23-A` 真 Kali 盘点复核通过**：`/opt/foam/bin/foam doctor --json` 与 `scan_tools()` 精准分出 `88/137` 可执行、`5` 仅包（`psexec.py`/`wmiexec.py`/`secretsdump.py`/`GetUserSPNs.py`/`getNPUsers.py`）、`44` 缺失、`0` 未知，地图 `2036 B ≤ 2048 B`，无缓存无工具子进程；
    - Kali 收尾：清空全部临时目录/测试 netns/veth/`DOCKER-USER` 规则，恢复 `net.ipv6.conf.all.forwarding=0`，删除 `/etc/sudoers.d/99-foam-r30-temp` 并验证 `sudo -k && sudo -n true` 恢复需密码。
  - **本机全量门禁与打包复验（macOS 26.3 arm64 / Python 3.12.14 / ruff 0.16.3）**：前序 `871e2fc` CI run [`50718591855`](https://github.com/Moxxkidd/foam/actions/runs/50718591855) 已 5/5 全绿；本次修复后 `.venv/bin/ruff check .` = `All checks passed!`、`git diff --check` 无输出、`.venv/bin/python -m pytest -q` = **`1205 passed, 48 skipped in 379.59s (0:06:19)`**，`/tmp` 干净构建 wheel `427964 B` / sdist `396138 B`（52 成员零泄漏、`52/52` 重构一致，已清理）。
- **已同步文档**：[R30.md](items/R30.md) 标为完成（`R30-AC01`–`AC04` 全核销，`R30-C` 仍暂缓）、[R23.md](items/R23.md) 追加真 Kali 复核实录、[v0.4.0.md](releases/v0.4.0.md) 解除 `R30-A/B` 阻塞并更新发布门槛与未验证面（后端 live 矩阵、`R22` 真 Kali 实弹、`R32` 真 Kali 工具样本与 `v0.3.0` 延续 UX 边界继续如实标为未验证）。
- **下一步入口**：**v0.4.0 全部代码条目与真机硬阻塞门均已完成**，尚未 bump `0.4.0`、未打 `v0.4.0` tag、未创建 GitHub Release；等待用户明确授权后即可执行正式发版流程（bump `0.4.0`、收口 3 处次要文档漂移、候选 CI、annotated `v0.4.0` tag 与 GitHub Release）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-29：v0.4.0 正式发布收官）

- **正式发布实录（详情见 [v0.4.0.md](releases/v0.4.0.md)）**：
  - **最终发布提交与 CI**：`f635c049a0a7600c245b10239d0fdc627d60c60d`（版本号 bump 至 `0.4.0` 并收口 `README.md`、`docs/e2e/scenarios.json`、`docs/e2e/README.md`、`docs/track-record.md`、`docs/backend-support-matrix.md` 文档漂移）。本机完整 `.venv/bin/python -m pytest -q` = **`1205 passed, 48 skipped in 383.88s`**、`.venv/bin/ruff check .` = `All checks passed!`、`git diff --check` 无输出；GitHub Actions CI run [`52326218391`](https://github.com/Moxxkidd/foam/actions/runs/52326218391)（`attempt=1/2` 仅因 GitHub 托管 macOS arm64 runner 容量不足未分配机器被取消、零测试失败；`attempt=3` 最终 **5/5 job 全绿**）；真 Kali（`6.12.38+kali-arm64`）`FOAM_INTEGRATION=1 tests/integration/test_protected_execution.py` = **`15 passed in 56.11s`** + 裸机 `/opt/foam` R30-A/B 联合实测与 `R23-A` 盘点实机复核全过。
  - **Tag 与 Release**：annotated tag `v0.4.0`（tag object `d00764f5975b436b33b3344fdb76bb98a0438927`，peeled commit `f635c049a0a7600c245b10239d0fdc627d60c60d`）已推送 `origin`；GitHub Release 已公开并设为 `latest`：<https://github.com/Moxxkidd/foam/releases/tag/v0.4.0>（资产：`foam-0.4.0-py3-none-any.whl` `428515 B`、`foam-0.4.0.tar.gz` `396672 B`、`SHA256SUMS` `178 B`，经 `52/52` sdist 重构全等、隔离 venv `127.0.0.1` 11 次回环请求 + TUI 只读冒烟、draft 下载 `shasum`/`cmp` 校验与第二干净 venv 重装通过，`/tmp/foam-v040-release` 已彻底清理）。未发布 PyPI，未修改历史 tag，未改动 [v0.3.0.md](releases/v0.3.0.md) 或 [v0.2.0.md](releases/v0.2.0.md)。
- **公开边界与暂缓项**：已如实公开披露未验证面（[backend-support-matrix.md](backend-support-matrix.md) 全部 5 组后端 live smoke、`R22` 真 Kali 实弹与多后端 live 对照、`R32` 真 Kali 实机样本及 token 节省效果、延续自 `v0.3.0` 的 ≥3 人试用/本地桌面 IME/窄屏 UX 边界）与暂缓项（`R30-C`、`R23-B/C`、`R24-B`、`R25`–`R27`）。
- **下一步入口**：v0.4.0 交付闭环完成；后续可选方向由用户裁定（如 [v0.4.x](releases/v0.4.x.md) 的可选 [R24](items/R24.md) 静态 HTML 报告导出、补齐真实 API 密钥的 live 后端矩阵冒烟 / R22 实弹评测、或窄屏 `TaskResultScreen` UX 优化）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-29：真 Kali 零费用补测 R22 隔离靶场与 R32-A 工具解析并修复 3 项兼容缺陷）

- **真实 Kali 零费用补测实录（`192.168.13.134`，`Kali GNU/Linux Rolling 2025.3` / `6.12.38+kali-arm64` / `Python 3.13.7` / `Docker 28.5.2`，零外部 LLM 调用、无 `sudo`、未改动已发布 `v0.4.0` tag / Release）**：
  - **`R22` 隔离靶场容器生命周期与真实 `RepoDigest` 实测通过（[R22.md](items/R22.md)）**：核验本地真实 `RepoDigest`（`bkimminich/juice-shop:latest` `linux/arm64` `sha256:73c53fbf442e8337b3ea3d98c7e8550308854701ebdfce4cc39768f36b75430e`、`tleemcjr/metasploitable2:latest` `linux/amd64` `sha256:e559450b37dccc1909eafa2df5b20bb052e1bd801246f4539a3ef183d5f7288a`），实跑 `tests/e2e/manage_lab.sh` 的 `list`/`preflight`/`up --require-pinned-digest`/`health`/`down`：`juice-shop`（`172.30.220.11:3000`）`3` 次 / `4.062s` 就绪、`metasploitable2`（`172.30.220.20`，`linux/amd64` + `-dit` 经 `qemu-x86_64`）`9` 次 / `24.007s` 就绪且 `21/22/80/139/445/6667` 全开，`protected` 对 `legacy` 专用场景（`metasploitable2`/`modern-multitool`）在 `preflight` 与 `up` 均显式拒绝且零创建；每次 `down` 均 `clean=true`、按 `foam.e2e.run` 核验零残留，且未触碰既有 19 个无关容器、5 个无关网络及 `~/foam-dev/scopes/htb-*.scope`。
  - **`R32-A` 真 Kali `ffuf 2.1.0-dev` 与 `nxc`/`netexec 1.4.0` 实机输出验证与根修（[R32.md](items/R32.md)）**：针对隔离靶场实采 14 组真机输出（`ffuf` JSON 文件/直喂/标准文本/`-c` ANSI/`-v` verbose/`-json` JSONL；`nxc`/`netexec` SMB/SSH/FTP 含 PTY ANSI 与负例），首测暴露并按红→绿 TDD 在 [parse.py](../src/foam/tools/parse.py) 与 [test_parse.py](../tests/test_parse.py) 根修 3 项真机兼容缺陷（① `_ffuf_parse_json_entries` 剥离 `\x1b[2K` ANSI 清除序列并跳过 `FFUFHASH` 回退键；② `_nxc_parse_cred_body` 剥离 `nxc 1.4.0` SSH `Linux - Shell access!` 等尾缀与 `(Guest)(Pwn3d!)` 相邻标签防污染入库 `secret`；③ `parse_netexec` 单机 `name==domain` 不拼接重复主机名）。修复后真 Kali 14/14 实采输出全绿（`summary ≤ 500 B`、零口令明文泄漏、`unverified` + `evidence_refs` 绑定与幂等去重），本机全量门 `.venv/bin/python -m pytest -q` = **`1207 passed, 48 skipped, 1 warning in 378.22s (0:06:18)`**、`.venv/bin/ruff check .` = **`All checks passed!`**、`git diff --check` 无输出；Kali `/tmp/foam-r22-r32-verify` 与本次临时容器/网络已彻底清理确认零残留。
- **关键边界与仍未验证面**：已发布 `v0.4.0` tag（`d00764f5975b436b33b3344fdb76bb98a0438927`）与 Release 未改动（已于 [v0.4.0.md](releases/v0.4.0.md) 末尾追加注记），本次 `parse.py` 修复位于 `main` 供后续 `v0.4.x` 纳入；**`nuclei` 真 Kali 实采**（Kali 未安装 `nuclei`，本轮不自动安装）、**`R32-B` 实弹 token 节省**、**`R22` 真 Kali 实弹 LLM 评测（`FOAM_E2E_LIVE=1`）**、**5 组后端 live smoke 矩阵**与 `v0.3.0` 延续 UX 边界仍公开标为未验证。
- **下一步入口**：等待用户裁定后续方向（如规划 `v0.4.1` 收口真机解析修复 / [R24](items/R24.md) 静态 HTML 报告 / 授权 API 密钥后的 live 后端与 R22 实弹评测）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。


## 当前状态（2026-12-29：切换 Kali 后端至 DeepSeek-V4.1-Flash 并完成 live smoke 实测）

- **用户指令与默认模型变更**：按用户指示将 [cli.py](../src/foam/cli.py) `DEFAULT_OPENAI_MODEL` 由 `"k3"` 改为 `"deepseek-flash"`（经实查 `https://api.deepseek.com/v1/models` 确认 `DeepSeek-V4.1-Flash` 的官方 API 模型 ID 为 `deepseek-flash`，另列出 `deepseek-v4-pro`），同步更新 [test_config.py](../tests/test_config.py) 默认值断言绑定至 `cli.DEFAULT_OPENAI_MODEL`；仅切换 Kali 运行时环境变量（未改动本机 Mac 环境，密钥绝不入库/不写 `config.json`）。
- **Kali 运行时配置与 DeepSeek live 实测（`192.168.13.134`，`Foam 0.4.0`）**：
  - 原子重写 Kali `~/.zshenv`（`0600`，单行无折行，`FOAM_LLM_BASE_URL="https://api.deepseek.com/v1"`、`FOAM_LLM_MODEL="deepseek-flash"`、`FOAM_LLM_API_KEY` 已设且不打印值）；
  - 真 Kali 实测 `OpenAICompatBackend` + `deepseek-flash`：`probe_connection()` 返回 `status="verified"`（`models=['deepseek-flash', 'deepseek-v4-pro']`）；首轮 `echo_smoke` 工具调用返回 `ReasoningDelta`（`saw_reasoning=True`、`65–75` 字符）+ 合法 `ToolCall('echo_smoke', {'text': 'ok'})` + `measured` usage（`in=341, out=61`）；次轮回传 `assistant(tool_calls)` + `tool` 结果收 `smoke-ok`（`in=420, out=5`），多轮工具调用原生兼容零报错；
  - 已同步更新 [backend-support-matrix.md](backend-support-matrix.md) 将 DeepSeek `deepseek-flash` 升级为 `0.4.0` live 通过（其余 4 组后端 Kimi K3 / Claude / GLM / OpenRouter 在 `0.4.0` 继续如实标为未验证）。
- **验证与同步**：本机全量 `.venv/bin/ruff check .` = `All checks passed!`、`git diff --check` 无输出、`.venv/bin/python -m pytest -q` = **`1207 passed, 48 skipped in 377.34s`**；推送后同步更新 Kali `~/foam-dev` 与用户态 `pipx` 安装（不改动已发布的 `v0.4.0` tag / Release）。根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。

## 当前状态（2026-12-29，R21 单轮 live smoke 复核通过）

- 真 Kali 在 `d56717e` 上直接运行 [R21 冒烟脚本](../tests/test_backends_live.py) 的 `run_backend_smoke()`，`deepseek-flash` 返回 `live_passed`。本次只收到 `echo_smoke` 调用及实测 usage，未收到正文或思考增量。完整字段见 [R21 补测记录](items/R21.md#r21-deepseek-flash)，与上面的两轮实测分开归档。
- [支持矩阵](backend-support-matrix.md)仅确认 `deepseek-flash` 通过。Kimi 鉴权失败，Claude、GLM、OpenRouter 与 `deepseek-v4-pro` 未测。后续补测按模型单独记录，保留[发布时的结论](releases/v0.4.0.md)。

## 当前状态（2026-12-29：真 Kali + deepseek-flash 完成 R22 3 次实弹评测、根修 3 项真机缺陷并记录 R32 观测）

- **真 Kali 实弹结果（[track-record.md](track-record.md)、[R22.md](items/R22.md)）**：在真实 Kali（`6.12.38+kali-arm64` / `Docker 28.5.2`，`legacy:scope_guard`，隔离网 `172.30.220.11:3000`，钉死 `bkimminich/juice-shop@sha256:73c53fbf...75430e`）完成 `juice-shop` × `deepseek-flash` **3 次独立重复实弹**（`FOAM_E2E_LIVE=1`，`--max-rounds 20 --max-wall-time 360`，每次重建干净容器并复查零残留）。`evaluate_repeat_batch(min_repeats=3)` 校验 `valid=True`，R22-AC02 严苛独立产物验收通过率 **`0 / 3（0%）`**（累计 `1,056,950` in / `28,184` out tokens、干预 `0`、越界拒绝 `7`，全部失败样本完整保留）：
  - 3/3 均自主完成 SQLi 与 `/ftp/` 绕过并命中 `Users`/`admin@juice-sh.op` 独立落盘标记，但 Trial 1（`aa6976e`）因 `gobuster -t 25` 致容器 Node V8 OOM 触发在途命令超时缺口（`540s` 外层终止、`verify=pending`）；Trials 2–3（`1055e16`，`86.4s` / `104.6s`）均达 `20/20` 轮上限（`budget_stopped`），虽 `parse_nmap` 自动入库且各登记 4 条 `vulns`，但在轮数耗尽前未调 `state_add_loot`（`loot=0<1`）且直接向 `outputs/`/`loot/` 写入未登记文件致 `foam verify` 严判 `files=unknown`（Foam 受管产物 `54/54`、`66/66` 零篡改）。
- **实弹驱动的 3 项最小 TDD 根修（均位于 `v0.4.0` 之后的 `main`，不动已发布 `v0.4.0` tag / Release）**：
  1. [budget.py](../src/foam/agent/budget.py) + [loop.py](../src/foam/agent/loop.py)（`1055e16`）：新增在途 `--max-wall-time` 看门狗与 `expand_budget` 重排，到期取消在途动作、收割进程组并落可核验 `stopped` 终态；
  2. [parse.py](../src/foam/tools/parse.py)（`1055e16`）：跳过前置 `cd`/`mkdir`/包装命令、按 `cd` 目录解析相对产物路径并补齐 `nmap`/`gobuster` `-oX`/`-o` 回退（未注册工具继续零介入），T2/T3 `parse_nmap` 即 2/2 实弹命中；
  3. [parse.py](../src/foam/tools/parse.py) + [records.py](../tests/e2e/records.py)（本归档提交）：`parse_whatweb` 补 `_strip_ansi` 修复真 Kali 彩色输出 `no_match`（T3 真实输出复验命中）；`render_sanitized_report()` 区分真 Kali `live_local` 与离线 fixture 并列出批次全部 SHA。最终本机沙盒外全量 `.venv/bin/python -m pytest -q` = **`1213 passed, 48 skipped, 1 warning in 380.09s`**、`ruff check .` = `All checks passed!`、`git diff --check` 无输出。
- **R32-B 诚实观测（[R32.md](items/R32.md)）**：3 次实弹（11–20 轮，单轮峰值 `prompt_tokens` `24k`–`34k` < 默认 `120k`）均未触发 `context_compressed`（`count=0`），**`R32-B` 长程压缩与 token 节省效果仍标为未验证**。
- **清理与剩余未验证边界**：Kali 已清空全部 `foam.e2e.run` 容器/网络（0 残留）与 `/tmp/foam-r22-live`（`TMP_EXISTS=NO`），既有 19 个无关容器、5 个无关网络与 `scopes/htb-*.scope` 零变动；仍未验证项包括 `sqlmap-wizard`/`metasploitable2`/`modern-multitool`（未装 `nuclei`）真 Kali 实弹、`protected` 实弹、裸 CLI 同口径对照、`R32-B` 长程压缩实弹效果、`nuclei` 真机实采与多后端横向 live 对照（`deepseek-v4-pro`/Kimi/Claude/GLM/OpenRouter）。
- **下一步入口**：等待用户裁定后续方向（如围绕 Trial 2/3 暴露的 `outputs/` 未登记产物与 20 轮内 `state_add_loot` 收尾工作流做最小体验优化、开启 `sqlmap-wizard`/`metasploitable2` 或低 context 上限长程实弹验证 `R32-B`、或规划 `v0.4.1` 收口真机补丁）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。

## 当前状态（2026-12-30：完成 v0.4.1 与 v0.5.0 轮次架构、版本清单与 R33–R38 规格定案）

- **纯文档规划定案（基于 `43a6f71`，零产品代码改动、未新跑产品测试）**：
  - 结合 `v0.4.0` 后真 Kali 实弹遥测与用户 16 项架构裁定，已落盘 [v0.4.1 → v0.5.0 轮次架构设计](roadmap/2026-12-30-v0.5.0-architecture.md)、维护版清单 [v0.4.1](releases/v0.4.1.md)、主线版清单 [v0.5.0](releases/v0.5.0.md)、[R33](items/R33.md)–[R38](items/R38.md) 规格及 [R24](items/R24.md) 升格修订（同步更新 [items/README.md](items/README.md) 与 [v0.4.x.md](releases/v0.4.x.md)）。
  - **既定关键契约**：`v0.5.0` 主攻现代 Web/API 实战底座（~70%）并扎实覆盖企业内网（~30%）；默认 2 KB 工具地图收拢为 Top 25 高壁垒工具（修 `impacket-*`/`bloodhound-python`，`foam doctor` 保留扩展盘点，冻结边缘 `parse.py` 正则）；单进程异步单层扇出子代理池（**不设并发硬上限与子配额**、全局总预算硬兜底 + 429 指数退避 + 分级暂停/插话/Kill）+ SQLite v5 双向共同看板 + 严格分区隔离（`scratch/<agent_id>/`、`ENGAGEMENT.md` 仅主代理可写、PTY 归属与移交）；纯 Python HTTP 证据代理 + 可选 Playwright 无头浏览/截图（零核心重依赖）+ 确定性独立 PoC 复验器（`source=harness_poc_verifier` 升 `verified`，硬禁 LLM 自证）；4 级统一事件协议直通 TUI 多视图与未来 `v0.6.0` GUI App（桌面交互截图留 `v0.6.0`）；`R24` 升格并入 `v0.5.0` 提供同源只读 HTML + 增强 MD 专业报告。
- **下一步入口**：按轮次从 **Wave 0（[v0.4.1](releases/v0.4.1.md) / [R33](items/R33.md)）** 开工——先复核并落地 `scratch/` 隔离工作区与预算收尾 `loot` 提醒，再推进 Wave 1（[R34](items/R34.md)、[R35](items/R35.md)）→ Wave 2（[R36](items/R36.md)、[R37](items/R37.md)、[R38](items/R38.md)）→ Wave 3（[R24](items/R24.md) 与 `v0.5.0` 发布验收）；根目录未跟踪文件 `kimi-debug-session_-20261104-034209.zip` 继续排除在所有 `git add` 之外。
