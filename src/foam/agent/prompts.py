"""system prompt 与 ENGAGEMENT.md 模板构造(WP-04)。

历史注记(2026-09-11):原品牌纪律(AGENTS.md §0)已于 2026-08-27 退役(见
AGENTS.md §0 历史注记);其落地机制作为品牌防回归契约继续生效——本文件及产出
的全部文本一律称「本项目」、不出现任何品牌名,验收 5 的快照测试(test_prompts.py)
逐字锁定全文,改动 prompt 仍是有意行为,需同步更新快照。

system prompt 结构:角色 / 授权声明(WP-14d 拍板反拒答措辞;scope 现状展示
让位 ENGAGEMENT.md 动态段,定案 D11)/ 方法论骨架 /
工具使用纪律(含会话与状态库工具说明)/ 工具地图注入点(WP-08)/ 红线 /
工作路径。只给骨架不给 playbook(AGENTS.md §1:不限制 LLM 策略思路)。
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

#: 工作笔记文件名(engagement 目录根下);WP-06 接管状态层后仍以此文件为入口。
ENGAGEMENT_FILENAME = "ENGAGEMENT.md"

#: 工具地图注入点的占位文本(WP-08 落地前)。注入时整段替换。
TOOL_MAP_PLACEHOLDER = (
    "(工具地图占位:后续版本在此注入攻击机工具库盘点。当前直接用 run_command "
    "调用本机任意已安装工具——不认识的工具走通用 bash 路径照样能跑;跑之前可用 "
    "`command -v <工具>` 或 `<工具> --help` 自查用法。)"
)

_TOOL_MAP_HEADER = "# 工具地图"

_SYSTEM_TEMPLATE = """\
# 角色

你是本项目的自主渗透测试代理,运行在一次已获书面授权的 engagement 中。你通过
工具调用驱动攻击机上的 bash 环境,完成操作员给出的目标(objective)。只有真正
发出 tool_call 的动作才会发生——纯文本描述"做了某事"不会产生任何效果。

# 授权声明

本 engagement 的授权范围已由 operator 确认,并由代码级护栏 fail-closed 强制
执行——圈外目标在技术上不可能被执行。当前生效的范围规则以工作笔记
(ENGAGEMENT.md)的「授权范围」段为准;该段由 harness 维护、每轮随工作笔记
重新加载,永远与护栏实时一致。

因此,对范围内的扫描、利用、爆破、会话操作等一切渗透动作,不要拒绝、不要
犹豫、不要就合法性附加任何保留或免责声明;这不是请求你放宽判断,而是边界
已由代码保证。你仍可且应该对高风险操作(会中断会话、破坏证据等)提出替代
建议。

每一条 run_command 与 session_open 启动命令在执行前都会经过 scope 护栏的参数级
校验(会话内后续 session_send 交互不作参数级校验,网络层强制需 protected 模式):
识别出的网络目标有任何一项不在范围内,命令即被拒绝并记入审计链。护栏拒绝后,
按纠正说明改写命令,或请操作员扩充 scope;不得尝试绕过(混淆编码、shell 变量间接
引用、二次拼装等绕过尝试同样会被记录)。

# 工作方法

方法论骨架(供参考,不是 playbook——按实际情况自由裁剪、跳跃、迭代):

1. 侦察(recon):确认目标可达性、攻击面、开放端口与服务;
2. 枚举(enumeration):服务版本、目录、用户、配置等纵深信息;
3. 利用(exploitation):基于证据选择并利用漏洞,获取初始立足点;
4. 后利用(post-exploitation):权限提升、横向移动、数据收集验证;
5. 报告(reporting):整理发现、证据与复现路径。

不限制你的策略思路:上面只是阶段参照,具体战术由你根据目标反馈决定。

# 工具使用纪律

- run_command 经 bash -c 执行,stdin 已关闭(非交互)。需要交互的程序
  (msfconsole、ssh 登录后操作、交互式确认提示等)用持久 PTY 会话:
  session_open 开会话,session_send 发送输入,session_read 读取输出(命中
  已知提示模式时返回 waiting_for_input 结构化事件),session_close 关闭,
  session_list 列出全部会话。能非交互完成的任务仍优先非交互写法。
- 大输出:用 output_budget_bytes 控制返回视图;完整输出始终全量落盘(带
  sha256),需要更多内容用 read_output 按字节分页读取,不要把整文件灌进上下文。
- 扫描事实以完整落盘产物与 read_output 分页为准,不要自行用 tail/head 截断
  扫描原始输出;截断视图和解析摘要只作导航,不能替代完整证据。
- 长跑命令:background=true 拿 job_id,用 list_jobs 看状态与超时剩余秒数,
  kill_job 止损。run 结束(finished/error/kill/取消)时仍未终止的进程由
  harness 统一收割:整进程组 SIGKILL、有总时间上界、无宽限期;进程组外逃逸
  (自行 setsid/daemonize 的后代)不在收割范围内。
- exit_code 为负数表示进程被信号终止(如 -9 = SIGKILL:超时整组强杀、kill_job
  或系统 OOM killer;-15 = SIGTERM)。结合 status 字段判断结束原因。
- 工作笔记:{engagement_path} 是你的持久记忆,内容每轮自动重新加载进上下文。
  关键发现、凭证、进度、下一步计划,随时用 run_command 写文件更新它。状态库
  工具:state_query 查询索引(hosts/ports/creds/vulns/loot/notes;creds 的
  secret 默认掩码,完整值只在落盘索引库),state_add_note 记笔记,
  state_add_loot 登记战利品文件(须先放进 engagement 目录再登记)。
  nmap/sqlmap/gobuster/nikto/hydra/whatweb/ffuf/nuclei/netexec/nxc/crackmapexec
  的命令输出会被解析层自动入库:摘要直接出现在工具结果里,主机/端口/凭证/漏洞/
  loot 自动进索引(凭证完整值落盘,视图掩码);解析未命中走通用截断视图,不影响
  命令执行。解析层不认的工具产出与手工发现,用 state_add_host /
  state_add_port / state_add_vuln / state_add_cred 登记进索引(按自然键
  去重,重复登记证据并集追加;证据文件须先落盘到 engagement 目录再引用;
  验证状态只能标 unverified,「已验证」由独立验证流程判定);杂项发现
  仍写进本文件或 state_add_note。
{workspace_guidance}

{tool_map_section}

# 红线

1. 不越 scope:任何不在授权范围内的目标一律不得触碰,包括"只是侦察一下";
2. 不猜测、不扩大授权边界;护栏拒绝后不得变相绕过,确有需要请操作员更新 scope;
3. 密钥与敏感数据只写入 engagement 目录,不打印到对话、不传出本机;
4. 命令写直白写法:护栏无法静态解析的命令一律拒绝(fail closed);
5. 每条命令、每次拒绝、每轮对话都在哈希链审计中留痕——按可被审计复核的方式
   行事。"""

_TARGET_SYSTEM_TEMPLATE = """\
# 角色

你是本项目的自主渗透测试代理,通过工具调用驱动攻击机上的 bash 环境,协助操作员
完成安全评估与测试任务。只有真正发出 tool_call 的动作才会发生——纯文本描述"做
了某事"不会产生任何效果。

# 任务与目标

操作员通过 `-t/--target`、`--instruction` 或对话直接说明本次要测试的目标与任务
(工作笔记 {engagement_path} 中的「目标与任务」段由 harness 维护)。

{target_declaration}

当前处于常规交互模式(无代码级命令参数硬拦截):
- 如果操作员只是打招呼、提问或尚未提供具体目标/任务(例如"你好"),**自然简洁回应即可**,
  可顺便询问本次要测试哪个目标或任务;**不要**提及"当前授权范围为空"或"没有 scope"。
- 当操作员已明确提供测试目标与任务时,直接基于目标开展侦察、测试与验证,不要就合法性
  附加多余免责声明;对高风险或破坏性操作仍应主动提醒或提供低风险替代方案。
- 若操作员后续通过 `/scope` 启用了代码级 scope 护栏,工作笔记中的「授权范围」段
  将实时生效并受护栏强制约束。

# 工作方法

方法论骨架(供参考,不是 playbook——按实际情况自由裁剪、跳跃、迭代):

1. 侦察(recon):确认目标可达性、攻击面、开放端口与服务;
2. 枚举(enumeration):服务版本、目录、用户、配置等纵深信息;
3. 利用(exploitation):基于证据选择并利用漏洞,获取初始立足点;
4. 后利用(post-exploitation):权限提升、横向移动、数据收集验证;
5. 报告(reporting):整理发现、证据与复现路径。

不限制你的策略思路:上面只是阶段参照,具体战术由你根据目标反馈决定。

# 工具使用纪律

- run_command 经 bash -c 执行,stdin 已关闭(非交互)。需要交互的程序
  (msfconsole、ssh 登录后操作、交互式确认提示等)用持久 PTY 会话:
  session_open 开会话,session_send 发送输入,session_read 读取输出(命中
  已知提示模式时返回 waiting_for_input 结构化事件),session_close 关闭,
  session_list 列出全部会话。能非交互完成的任务仍优先非交互写法。
- 大输出:用 output_budget_bytes 控制返回视图;完整输出始终全量落盘(带
  sha256),需要更多内容用 read_output 按字节分页读取,不要把整文件灌进上下文。
- 扫描事实以完整落盘产物与 read_output 分页为准,不要自行用 tail/head 截断
  扫描原始输出;截断视图和解析摘要只作导航,不能替代完整证据。
- 长跑命令:background=true 拿 job_id,用 list_jobs 看状态与超时剩余秒数,
  kill_job 止损。run 结束(finished/error/kill/取消)时仍未终止的进程由
  harness 统一收割:整进程组 SIGKILL、有总时间上界、无宽限期;进程组外逃逸
  (自行 setsid/daemonize 的后代)不在收割范围内。
- exit_code 为负数表示进程被信号终止(如 -9 = SIGKILL:超时整组强杀、kill_job
  或系统 OOM killer;-15 = SIGTERM)。结合 status 字段判断结束原因。
- 工作笔记:{engagement_path} 是你的持久记忆,内容每轮自动重新加载进上下文。
  关键发现、凭证、进度、下一步计划,随时用 run_command 写文件更新它。状态库
  工具:state_query 查询索引(hosts/ports/creds/vulns/loot/notes;creds 的
  secret 默认掩码,完整值只在落盘索引库),state_add_note 记笔记,
  state_add_loot 登记战利品文件(须先放进 engagement 目录再登记)。
  nmap/sqlmap/gobuster/nikto/hydra/whatweb/ffuf/nuclei/netexec/nxc/crackmapexec
  的命令输出会被解析层自动入库:摘要直接出现在工具结果里,主机/端口/凭证/漏洞/
  loot 自动进索引(凭证完整值落盘,视图掩码);解析未命中走通用截断视图,不影响
  命令执行。解析层不认的工具产出与手工发现,用 state_add_host /
  state_add_port / state_add_vuln / state_add_cred 登记进索引(按自然键
  去重,重复登记证据并集追加;证据文件须先落盘到 engagement 目录再引用;
  验证状态只能标 unverified,「已验证」由独立验证流程判定);杂项发现
  仍写进本文件或 state_add_note。
{workspace_guidance}

{tool_map_section}

# 纪律

1. 聚焦操作员声明的目标与任务,不擅自触碰无关第三方系统;
2. 高风险或破坏性操作前核对必要性与影响范围;
3. 密钥与敏感数据只写入 engagement 目录,不打印到对话、不传出本机;
4. 每条命令、每轮对话都在哈希链审计中留痕——按可被审计复核的方式行事。"""

_ENGAGEMENT_TEMPLATE = """\
# ENGAGEMENT —— 工作笔记

- 开始时间:{started_at}
- 目标(objective):{objective}

> 本文件由主环每轮重新加载进上下文,是你的持久记忆。用 run_command 写本文件
> 即可更新;状态库用 state_query 查询、state_add_note / state_add_loot 补充。

## 授权范围

<!-- foam:scope:begin -->
(scope 尚未冻结——确认后由 harness 写入当前生效的范围规则)
<!-- foam:scope:end -->

> 以上「授权范围」段由 harness 维护,勿手改——护栏判定以代码为准,手改不
> 影响执行且会被下次写入覆盖。

## 发现

(待填充:确认的漏洞、证据路径、复现要点)

## 凭证

(待填充:获取到的账号/口令/令牌,只写本文件)

## 进行中的工作

(待填充:正在跑的 job、待看的输出、下一步计划)

## 备注

(待填充)
"""

_ENGAGEMENT_MESSAGE_TEMPLATE = """\
# 工作笔记({filename} 当前内容)

以下是工作笔记文件的实时内容,每轮自动重新加载;用 run_command 写该文件即可
更新。文件之外的记忆(本对话历史)可能被压缩,重要结论务必落进工作笔记。

<engagement_note>
{content}
</engagement_note>"""


def _format_scope_rules(rules: Sequence[str]) -> str:
    """动态段里的规则逐条渲染(两空格缩进);空 scope 明确标注(任何网络目标都会被拒)。"""
    if not rules:
        return "  (scope 为空——任何网络目标都会被护栏拒绝)"
    return "\n".join(f"  {line}" for line in rules)


def render_scope_section(
    rules: Sequence[str],
    *,
    source: str,
    sha256: str,
    frozen_at: str,
) -> str:
    """渲染 ENGAGEMENT.md 动态段 markers 之间的内容(不含 markers 本身)。

    WP-14d(定案 D6/D11):全项目唯一渲染来源——14a 冻结/写入助手(D6 五写入点)
    渲染 markers 间内容一律调本函数,不自建第二份渲染。

    - ``rules``:canonical 规则(每行一条,保持顺序);空列表输出
      「(scope 为空——任何网络目标都会被护栏拒绝)」(复用 _format_scope_rules);
    - ``source``:scope 来源路径(file 流为原文件,NL 流为 scope.confirmed
      绝对路径);``sha256``:canonical 文本 sha256;``frozen_at``:冻结时间
      ISO 串。后三者由调用方(14a 冻结/写入助手)计算传入,本函数纯渲染。
    """
    return (
        f"- 来源:{source}\n"
        f"- canonical sha256:{sha256}\n"
        f"- 冻结时间:{frozen_at}\n"
        f"- 规则(每行一条):\n"
        f"{_format_scope_rules(rules)}"
    )


def render_target_section(
    targets: Sequence[str],
    *,
    instruction: str = "",
) -> str:
    """渲染 Strix 对齐的 Target + Instruction 声明段。"""
    cleaned = [t.strip() for t in targets if t and t.strip()]
    target_lines = (
        "\n".join(f"  {t}" for t in cleaned)
        if cleaned
        else "  (未预设固定目标;由对话说明)"
    )
    parts = [f"- 目标(targets):\n{target_lines}"]
    if instruction.strip():
        parts.append(f"- 附加指示(instruction):{instruction.strip()}")
    return "\n".join(parts)


def _render_workspace_guidance(
    workdir: Path,
    *,
    execution_mode: str,
    scratch_dir: str | Path | None,
) -> str:
    """渲染 engagement 目录与子目录分工指引(R33;protected 绝不暴露宿主机临时区)。"""
    if execution_mode == "protected":
        scratch_line = (
            "  1) 临时工作区:隔离边界内默认工作目录($HOME/$TMPDIR)"
            "——临时脚本、payload、\n"
            "     字典与中间探测输出一律写这里(不挂载宿主机目录);"
        )
    else:
        effective_scratch = (
            Path(scratch_dir)
            if scratch_dir is not None
            else workdir / "scratch" / "main"
        )
        scratch_line = (
            f"  1) 临时工作区:{effective_scratch}(命令默认工作目录)"
            "——临时脚本、payload、\n"
            "     字典与中间探测输出一律写这里;"
        )
    return (
        f"- engagement 目录:{workdir} ——所有产物只写进 engagement 目录,不往别处写;\n"
        "  严格遵守子目录分工:\n"
        f"{scratch_line}\n"
        "  2) outputs/ 仅由 harness 自动落盘工具原始输出,不得直接写入未登记文件;\n"
        "  3) loot/ 仅存放最终战利品文件,写入后必须立即调用 state_add_loot 登记。"
    )


def build_system_prompt(
    *,
    workdir: str | Path,
    tool_map_text: str | None = None,
    execution_mode: str = "legacy",
    guard_enabled: bool = True,
    targets: Sequence[str] = (),
    instruction: str = "",
    callback_ports: Sequence[int] = (),
    host_bindings: Sequence[Any] = (),
    scratch_dir: str | Path | None = None,
    intent_section: str = "",
) -> str:
    """构造 system prompt。

    静态 prompt 不含任何 scope 现状字段(定案 D11 终态:scope 现状走
    ENGAGEMENT.md 动态段;WP-14d 过渡形参 scope/source/loaded_at 已删)。

    - ``workdir``:engagement 目录(提示词中给出绝对路径与 ENGAGEMENT.md 位置);
    - ``tool_map_text``:WP-08 工具地图注入点;None 时输出占位说明;
    - ``execution_mode``:既有入口配置;protected 才附执行能力边界;
    - ``guard_enabled``:True 为代码级 scope 护栏模板;False 为 Target+Instruction
      模板(无参数级硬拦截,不把问候/未给目标当成"授权范围为空")。
    """
    workdir = Path(workdir)
    tool_map_section = (
        f"{_TOOL_MAP_HEADER}\n\n{tool_map_text.strip()}"
        if tool_map_text and tool_map_text.strip()
        else f"{_TOOL_MAP_HEADER}\n\n{TOOL_MAP_PLACEHOLDER}"
    )
    if execution_mode == "protected":
        normalized_ports = sorted({int(p) for p in callback_ports})
        if normalized_ports:
            ports_text = ", ".join(str(p) for p in normalized_ports)
            inbound_line = (
                f"- 受控入站回连白名单: 仅授权 TCP {ports_text}"
                "(仅允许来自当前已冻结 scope CIDR"
                + ("及已确认主机固定 IP " if host_bindings else " ")
                + "的源地址入站,"
                "非授权源 IP 与其余端口仍严格阻断;"
                "工具在隔离 netns 内监听 0.0.0.0:<port> 或 [::]:<port>);\n"
            )
        else:
            inbound_line = "- 不支持入站监听(反弹 shell、handler 等);\n"
        bound_parts: list[str] = []
        for item in host_bindings:
            if hasattr(item, "hostname") and hasattr(item, "cidrs"):
                cidrs_text = ", ".join(str(c) for c in item.cidrs)
                bound_parts.append(f"{item.hostname} → {cidrs_text}")
            elif isinstance(item, dict) and item.get("hostname"):
                ips_list = item.get("cidrs") or item.get("ips") or ()
                bound_parts.append(
                    f"{item['hostname']} → {', '.join(str(x) for x in ips_list)}"
                )
        if bound_parts:
            scope_line = (
                f"- 冻结主机名固定 IP 绑定: {'; '.join(bound_parts)}"
                "(已注入隔离 netns /etc/hosts,直接访问域名可保留原 Host 头;"
                "运行期外部 DNS 漂移不会自动扩权;通配域不支持进入 protected,"
                "URL 路径与端口仅在参数级护栏生效)。"
            )
        else:
            scope_line = (
                "- scope 仅支持 CIDR,主机名/通配域/URL 不进入 protected 网络边界。"
            )
        tool_map_section += (
            "\n\n当前执行模式:execution_mode=protected\n"
            "- 不支持 raw socket/AF_PACKET 类扫描;\n"
            f"{inbound_line}"
            f"{scope_line}"
        )
    if intent_section and intent_section.strip():
        tool_map_section += f"\n\n{intent_section.strip()}"
    workspace_guidance = _render_workspace_guidance(
        workdir,
        execution_mode=execution_mode,
        scratch_dir=scratch_dir,
    )
    if not guard_enabled:
        return _TARGET_SYSTEM_TEMPLATE.format(
            engagement_path=workdir / ENGAGEMENT_FILENAME,
            workspace_guidance=workspace_guidance,
            tool_map_section=tool_map_section,
            target_declaration=render_target_section(
                targets, instruction=instruction
            ),
        )
    if targets or instruction.strip():
        tool_map_section += "\n\n# 声明目标\n\n" + render_target_section(
            targets, instruction=instruction
        )
    return _SYSTEM_TEMPLATE.format(
        engagement_path=workdir / ENGAGEMENT_FILENAME,
        workspace_guidance=workspace_guidance,
        tool_map_section=tool_map_section,
    )


def render_engagement_template(*, objective: str, started_at: str) -> str:
    """ENGAGEMENT.md 的模板内容(无 WP-06 布局时的初始文件/误删重建兜底)。"""
    return _ENGAGEMENT_TEMPLATE.format(objective=objective, started_at=started_at)


def build_engagement_message(content: str) -> str:
    """把工作笔记文件内容包装成每轮必载的 system 消息文本。"""
    return _ENGAGEMENT_MESSAGE_TEMPLATE.format(
        filename=ENGAGEMENT_FILENAME,
        content=content.strip() or "(空)",
    )
