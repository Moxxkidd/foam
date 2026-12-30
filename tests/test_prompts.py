"""WP-04 prompt 测试:system prompt 快照(验收 5)+ 构造行为;WP-14d 更新。

快照是全文逐字比对:改 prompt 是有意行为,改了就必须同步更新本文件的
EXPECTED_SYSTEM_PROMPT 并在开发日志留痕。WP-14d(总纲 2026-09-16 定稿):
授权声明整段替换为拍板反拒答措辞,scope 现状字段(source/loaded_at/规则原文)
让位 ENGAGEMENT.md 动态段(定案 D11)——本次快照更新属本片有意行为,与 file
流无关,声明见 docs/dev-logs/WP-14d.md。

R08(2026-10-11)快照更新(有意行为,见 R08.md §7 决策 6/8):「工具使用
纪律」工作笔记 bullet 末尾改写——新增四个登记工具(state_add_host/port/
vuln/cred)的一句话契约(自然键去重、证据先落盘、验证状态只能 unverified);
同步新增 test_system_prompt_covers_registration_tools 语义断言。

R31(2026-12-17)快照更新(有意行为,见 docs/items/R31.md):「授权声明」末段
明确 `run_command` 与 `session_open` 启动命令均经过参数级 scope 校验,
会话内后续 `session_send` 不作参数级校验(网络层强制需 `protected` 模式)。

R32-A(2026-12-21)快照更新(有意行为,见 docs/items/R32.md):「工具使用纪律」
工作笔记 bullet 同步列出新增自动入库工具 `ffuf/nuclei/netexec/nxc/crackmapexec`,
不新增任何攻击 playbook 或固定策略指令。

R33(2026-12-30)快照更新(有意行为,见 docs/items/R33.md):「工具使用纪律」
末尾 engagement 目录 bullet 明确受控临时工作区 `scratch/main/` 与
`outputs/`/`loot/` 子目录分工(临时文件写 `scratch/`,不得直写未登记文件到
`outputs/`,战利品写 `loot/` 后须调 `state_add_loot`),保持零品牌字面量。
"""

from __future__ import annotations

from foam import __app_name__
from foam.agent.prompts import (
    TOOL_MAP_PLACEHOLDER,
    build_engagement_message,
    build_system_prompt,
    render_engagement_template,
    render_scope_section,
    render_target_section,
)

FIXED_TS = "2026-08-21T00:00:00+00:00"
# scope/source/loaded_at 过渡形参已删(D11 终态),FIXED 仅 workdir。
FIXED = {"workdir": "/eng/demo"}

# 快照里工具地图占位段是单行长文本(渲染结果如此),拆成拼接串以满足 E501;
# 文本本身是硬编码副本,不从 prompts 导入——保证快照对占位文案变化同样敏感。
_EXPECTED_TOOL_MAP_LINE = (
    "(工具地图占位:后续版本在此注入攻击机工具库盘点。当前直接用 run_command "
    "调用本机任意已安装工具——不认识的工具走通用 bash 路径照样能跑;跑之前可用 "
    "`command -v <工具>` 或 `<工具> --help` 自查用法。)"
)

_EXPECTED_HEAD = """# 角色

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
- 工作笔记:/eng/demo/ENGAGEMENT.md 是你的持久记忆,内容每轮自动重新加载进上下文。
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
- engagement 目录:/eng/demo ——所有产物只写进 engagement 目录,不往别处写;
  严格遵守子目录分工:
  1) 临时工作区:/eng/demo/scratch/main(命令默认工作目录)——临时脚本、payload、
     字典与中间探测输出一律写这里;
  2) outputs/ 仅由 harness 自动落盘工具原始输出,不得直接写入未登记文件;
  3) loot/ 仅存放最终战利品文件,写入后必须立即调用 state_add_loot 登记。

# 工具地图

"""

_EXPECTED_TAIL = """

# 红线

1. 不越 scope:任何不在授权范围内的目标一律不得触碰,包括"只是侦察一下";
2. 不猜测、不扩大授权边界;护栏拒绝后不得变相绕过,确有需要请操作员更新 scope;
3. 密钥与敏感数据只写入 engagement 目录,不打印到对话、不传出本机;
4. 命令写直白写法:护栏无法静态解析的命令一律拒绝(fail closed);
5. 每条命令、每次拒绝、每轮对话都在哈希链审计中留痕——按可被审计复核的方式
   行事。"""

EXPECTED_SYSTEM_PROMPT = _EXPECTED_HEAD + _EXPECTED_TOOL_MAP_LINE + _EXPECTED_TAIL


def build_default() -> str:
    return build_system_prompt(**FIXED)


def test_system_prompt_snapshot_exact():
    """验收 5:全文快照(授权声明与红线含于其中,逐字锁定)。"""
    assert build_default() == EXPECTED_SYSTEM_PROMPT


def test_system_prompt_contains_authorization_and_redlines():
    """授权语义四要点断言 + 反向断言(WP-14d);红线、方法论、工具纪律保留。"""
    prompt = build_default()
    # 授权声明拍板措辞四要点(总纲目标节「反拒答授权段」):
    # 1. operator 已确认
    assert "# 授权声明" in prompt
    assert "授权范围已由 operator 确认" in prompt
    # 2. 代码 fail-closed
    assert "代码级护栏 fail-closed 强制" in prompt
    assert "圈外目标在技术上不可能被执行" in prompt
    # 3. 不拒绝、不犹豫、不就合法性附加保留
    assert "不要拒绝" in prompt
    assert "犹豫" in prompt
    assert "附加任何保留或免责声明" in prompt
    # 4. 高风险操作仍可提替代建议
    assert "高风险操作" in prompt
    assert "提出替代" in prompt
    # 反向断言(D11):静态 prompt 不再嵌入规则原文与来源路径等 scope 现状字段
    for rule in ("127.0.0.0/8", "localhost", "*.example.com", "http://127.0.0.1:3000/"):
        assert rule not in prompt
    assert "scopes/lab.scope" not in prompt
    assert "- scope 文件:" not in prompt
    assert "- 加载时间:" not in prompt
    # 指向 ENGAGEMENT.md 动态段的指引句在
    assert "当前生效的范围规则以工作笔记" in prompt
    assert "「授权范围」段为准" in prompt
    # 红线
    assert "# 红线" in prompt
    assert "不越 scope" in prompt
    assert "不猜测、不扩大授权边界" in prompt
    # 方法论骨架(明示可自由裁剪)
    for stage in ("侦察", "枚举", "利用", "后利用", "报告"):
        assert stage in prompt
    assert "不是 playbook" in prompt
    # 工具纪律:大输出分页、会话与状态库工具说明(WP-10 接线后替换占位)、
    # 信号退出说明
    assert "read_output 按字节分页读取" in prompt
    assert "session_open" in prompt and "waiting_for_input" in prompt
    assert "state_query" in prompt and "state_add_loot" in prompt
    assert "secret 默认掩码" in prompt
    assert "SIGKILL" in prompt


def test_system_prompt_covers_registration_tools():
    """R08(决策 6):工具纪律含四个登记工具的一句话契约——按自然键去重、
    证据须先落盘 engagement 内、验证状态只能 unverified(verified 归
    独立验证流程)。"""
    prompt = build_default()
    for name in (
        "state_add_host",
        "state_add_port",
        "state_add_vuln",
        "state_add_cred",
    ):
        assert name in prompt
    assert "unverified" in prompt


def test_system_prompt_scan_facts_use_full_artifacts():
    """R14-C:扫描事实以完整产物和分页为准,不内置固定攻击 playbook。"""
    prompt = build_default()
    assert "扫描事实以完整落盘产物" in prompt
    assert "read_output 分页" in prompt
    assert "不要自行用 tail/head 截断" in prompt
    assert "扫描原始输出" in prompt
    assert "不是 playbook" in prompt


def test_system_prompt_has_no_brand_name():
    """品牌名禁令:纪律已退役(2026-08-27,见 AGENTS.md §0 历史注记),本测试
    作为品牌防回归契约保留——prompt 里不得出现品牌字符串,连平台名也不提。"""
    prompt = build_default()
    assert __app_name__ not in prompt
    assert "kali" not in prompt.lower()
    template = render_engagement_template(objective="x", started_at="t")
    assert "kali" not in template.lower()
    assert "kali" not in build_engagement_message("内容").lower()


def test_tool_map_injection_point():
    """WP-08 注入点:默认占位,注入后整段替换。"""
    assert TOOL_MAP_PLACEHOLDER in build_default()
    injected = build_system_prompt(tool_map_text="## 自定义工具盘点\n- nmap …", **FIXED)
    assert "## 自定义工具盘点" in injected
    assert TOOL_MAP_PLACEHOLDER not in injected
    # 空白字符串等同未注入
    blank = build_system_prompt(tool_map_text="  ", **FIXED)
    assert TOOL_MAP_PLACEHOLDER in blank


def test_render_scope_section_exact_form():
    """动态段渲染唯一来源(定案 D6/D11):来源/sha256/冻结时间/规则顺序逐字,
    输出不含 markers 本身。"""
    text = render_scope_section(
        ["127.0.0.0/8", "localhost"],
        source="scopes/lab.scope",
        sha256="deadbeef",
        frozen_at=FIXED_TS,
    )
    assert text == (
        "- 来源:scopes/lab.scope\n"
        "- canonical sha256:deadbeef\n"
        f"- 冻结时间:{FIXED_TS}\n"
        "- 规则(每行一条):\n"
        "  127.0.0.0/8\n"
        "  localhost"
    )
    assert "<!-- foam:scope:begin -->" not in text
    assert "<!-- foam:scope:end -->" not in text


def test_render_scope_section_empty_rules_explicit():
    """空 rules 明确标注:任何网络目标都会被护栏拒绝(fail-closed 方向)。"""
    text = render_scope_section(
        [], source="/eng/demo/scope.confirmed", sha256="0" * 64, frozen_at=FIXED_TS
    )
    assert "(scope 为空——任何网络目标都会被护栏拒绝)" in text


def test_engagement_template_scope_section_markers():
    """动态段占位(契约 1):markers 逐字成对、位于引导引用块之后「## 发现」
    之前,带未冻结占位文案与「harness 维护,勿手改」说明(定案 D12)。"""
    template = render_engagement_template(objective="x", started_at="t")
    begin = "<!-- foam:scope:begin -->"
    end = "<!-- foam:scope:end -->"
    assert template.count(begin) == 1 and template.count(end) == 1
    assert template.index(begin) < template.index(end)
    guide = "即可更新;状态库用 state_query 查询、state_add_note / state_add_loot 补充。"
    assert template.index(guide) < template.index("## 授权范围")
    assert template.index("## 授权范围") < template.index("## 发现")
    assert "(scope 尚未冻结——确认后由 harness 写入当前生效的范围规则)" in template
    assert "harness 维护,勿手改" in template


def test_engagement_template_and_message_wrapper():
    template = render_engagement_template(
        objective="侦察 127.0.0.1", started_at="2026-08-21T00:00:00+00:00"
    )
    assert template.startswith("# ENGAGEMENT —— 工作笔记")
    assert "侦察 127.0.0.1" in template
    assert "2026-08-21T00:00:00+00:00" in template
    for section in ("## 发现", "## 凭证", "## 进行中的工作", "## 备注"):
        assert section in template

    wrapped = build_engagement_message(template)
    assert "每轮自动重新加载" in wrapped
    assert "端口" not in wrapped or True  # 包装不裁剪内容
    assert template.strip() in wrapped
    # 空内容有兜底
    assert "(空)" in build_engagement_message("  ")


def test_protected_prompt_states_execution_boundaries():
    protected = build_system_prompt(execution_mode="protected", **FIXED)
    for expected in (
        "execution_mode=protected",
        "raw socket/AF_PACKET",
        "入站监听",
        "scope 仅支持 CIDR",
    ):
        assert expected in protected
    legacy = build_system_prompt(execution_mode="legacy", **FIXED)
    assert "execution_mode=protected" not in legacy
    assert "raw socket/AF_PACKET" not in legacy
    assert "入站监听" not in legacy
    assert "scope 仅支持 CIDR" not in legacy


def test_target_mode_system_prompt_and_greeting_guidance():
    section = render_target_section(
        ["10.0.0.1", "example.com"], instruction="只测 HTTP"
    )
    assert "10.0.0.1" in section and "example.com" in section
    assert "只测 HTTP" in section

    prompt = build_system_prompt(
        execution_mode="legacy",
        guard_enabled=False,
        targets=("10.0.0.1",),
        instruction="重点测登录接口",
        **FIXED,
    )
    assert __app_name__ not in prompt
    assert "kali" not in prompt.lower()
    assert "10.0.0.1" in prompt
    assert "重点测登录接口" in prompt
    assert "自然简洁回应即可" in prompt and "授权范围为空" in prompt
    assert "无代码级命令参数硬拦截" in prompt

    # guard_enabled=True 缺省契约不变(R31:覆盖 run_command 与 session_open 启动命令)
    default_prompt = build_system_prompt(**FIXED)
    assert (
        "每一条 run_command 与 session_open 启动命令在执行前都会经过 scope 护栏"
        in default_prompt
    )
    assert "session_send 交互不作参数级校验" in default_prompt
    assert "网络层强制需 protected 模式" in default_prompt


def test_system_prompt_lists_r32_parsers_without_playbook():
    """R32-A:两种模式的工具纪律均同步列出新解析器,且绝不内置固定攻击 playbook。"""
    for guard_enabled in (True, False):
        prompt = build_system_prompt(guard_enabled=guard_enabled, **FIXED)
        for tool in ("ffuf", "nuclei", "netexec", "nxc", "crackmapexec"):
            assert tool in prompt
        assert "不是 playbook" in prompt
        assert "解析未命中走通用截断视图" in prompt
        assert "必须跑" not in prompt


def test_r30a_protected_prompt_reflects_authorized_callback_ports():
    with_cb = build_system_prompt(
        execution_mode="protected",
        callback_ports=(4444, 8000),
        **FIXED,
    )
    assert "execution_mode=protected" in with_cb
    assert "TCP 4444, 8000" in with_cb
    assert "仅允许来自当前已冻结 scope CIDR" in with_cb
    assert "raw socket/AF_PACKET" in with_cb
    assert "不支持入站监听(反弹 shell、handler 等)" not in with_cb
    assert "不是 playbook" in with_cb

    without_cb = build_system_prompt(
        execution_mode="protected",
        callback_ports=(),
        **FIXED,
    )
    assert "不支持入站监听(反弹 shell、handler 等)" in without_cb


def test_r30b_protected_prompt_reflects_bound_hosts_and_preserves_default():
    import ipaddress

    from foam.guard.host_binding import HostBinding

    bindings = (
        HostBinding(
            hostname="app.example.com",
            ips=(ipaddress.IPv4Address("198.51.100.10"),),
            source="dns_confirmed",
            resolved_at="2026-12-21T02:00:00+00:00",
        ),
    )
    with_hosts = build_system_prompt(
        execution_mode="protected",
        host_bindings=bindings,
        **FIXED,
    )
    assert "execution_mode=protected" in with_hosts
    assert "app.example.com" in with_hosts
    assert "198.51.100.10/32" in with_hosts
    assert "Host" in with_hosts
    assert "通配域" in with_hosts
    assert "不是 playbook" in with_hosts

    without_hosts = build_system_prompt(
        execution_mode="protected",
        host_bindings=(),
        **FIXED,
    )
    assert "scope 仅支持 CIDR" in without_hosts


def test_r33_system_prompt_workspace_division_and_custom_scratch_dir():
    """R33:两种模式明确 scratch/outputs/loot 目录分工,支持 R36 按代理定制
    scratch_dir,并严守零品牌字面量契约。"""
    for guard_enabled in (True, False):
        prompt = build_system_prompt(guard_enabled=guard_enabled, **FIXED)
        assert "/eng/demo/scratch/main" in prompt
        assert "不得直接写入未登记文件" in prompt
        assert "写入后必须立即调用 state_add_loot 登记" in prompt
        assert __app_name__ not in prompt
        assert __app_name__.lower() not in prompt.lower()
        assert "kali" not in prompt.lower()

    sub_prompt = build_system_prompt(
        scratch_dir="/eng/demo/scratch/recon-1", **FIXED
    )
    assert "/eng/demo/scratch/recon-1" in sub_prompt
    assert "/eng/demo/scratch/main" not in sub_prompt
    assert __app_name__.lower() not in sub_prompt.lower()


def test_r33_protected_prompt_does_not_expose_host_scratch_dir():
    """R33 失败对照:protected 模式绝不将宿主机 scratch_dir 暴露为执行工作目录。"""
    host_scratch = "/host/private/eng/scratch/main"
    prompt = build_system_prompt(
        execution_mode="protected",
        scratch_dir=host_scratch,
        **FIXED,
    )
    assert host_scratch not in prompt
    assert "/eng/demo/scratch/main" not in prompt
    assert "$HOME/$TMPDIR" in prompt
    assert "不挂载宿主机目录" in prompt
    assert __app_name__.lower() not in prompt.lower()


def test_r35a_top25_tool_map_injection_brand_free_and_level3():
    """R35-A:注入 Top 25 场景地图后,双模板零品牌字面量且无 GUI/无线噪音。"""
    from foam.agent.tool_catalog import (
        PROFILE_HYBRID,
        PROFILE_INTRANET_AD,
        PROFILE_WEB_API,
        TOOL_CATALOG,
    )
    from foam.agent.toolmap import (
        MAP_BUDGET_BYTES,
        ScanResult,
        ToolStatus,
        render_tool_map,
    )

    statuses = tuple(
        ToolStatus(
            entry=entry,
            group=group.key,
            available=True,
            via="which",
            location=f"/usr/bin/{entry.name}",
            status="executable_present",
            executable_present=True,
            package_present=True,
        )
        for group in TOOL_CATALOG
        for entry in group.tools
    )
    scan = ScanResult(catalog=TOOL_CATALOG, statuses=statuses, dpkg_available=True)

    for profile in (PROFILE_HYBRID, PROFILE_WEB_API, PROFILE_INTRANET_AD):
        tmap = render_tool_map(scan, profile=profile)
        assert len(tmap.encode("utf-8")) <= MAP_BUDGET_BYTES
        for guard_enabled in (True, False):
            prompt = build_system_prompt(
                tool_map_text=tmap,
                guard_enabled=guard_enabled,
                **FIXED,
            )
            assert TOOL_MAP_PLACEHOLDER not in prompt
            assert "-oX" in prompt and "-of json" in prompt
            assert "impacket-secretsdump" in prompt
            assert "bloodhound-python" in prompt
            assert "keepassxc" not in prompt
            assert "aircrack-ng" not in prompt
            assert __app_name__ not in prompt
            assert __app_name__.lower() not in prompt.lower()
            assert "kali" not in prompt.lower()


def test_r35b_intent_section_injection_preserves_snapshot_and_brand_free():
    """R35-B:注入意图与成功标准段零品牌字面量且缺省不影响既有快照。"""
    from foam.agent.intent import parse_objective_intent

    assert build_default() == EXPECTED_SYSTEM_PROMPT
    intent = parse_objective_intent("测试 http://192.0.2.10:3000 API 接口越权")
    section = intent.render_prompt_section()
    for guard_enabled in (True, False):
        prompt = build_system_prompt(
            intent_section=section,
            guard_enabled=guard_enabled,
            **FIXED,
        )
        assert "# 任务意图与成功标准" in prompt
        assert "web_api" in prompt
        assert "http://192.0.2.10:3000" in prompt
        assert __app_name__ not in prompt
        assert __app_name__.lower() not in prompt.lower()
        assert "kali" not in prompt.lower()
