"""静态工具目录(WP-08 / R35-A):分层为 Top 25 高壁垒核心目录与扩展诊断目录。

本文件只放**数据与纯常量契约**,逻辑在 toolmap.py:

- ``TIER_CORE_TOP25``(``core_top25``):25 个高壁垒工具(网络测绘 5、漏洞库与重型利用 5、
  企业内网/AD 协议栈 7、隧道与交互 4、算力/抓包/逆向 4),作为默认注入 system prompt
  的 2 KB 地图主体,在全装环境下维持 ``level=3``(含一句话用途与关键非交互/JSON 参数);
- ``TIER_EXTENDED``(``extended``):其余扩展工具保留于完整目录,供 ``foam doctor``
  排障诊断与显式全量盘点使用,不挤占默认 prompt 地图预算;
- ``ToolEntry.name`` 是主命令名(首选探测键),``aliases`` 为兼容多发行版/安装形态的
  双入口备选命令名(如 ``impacket-*`` 与 ``*.py``、``httpx`` 与 ``httpx-toolkit``),
  ``package`` / ``extra_packages`` 用于 dpkg 只读包存在判别;
- 品牌纪律:目录数据与渲染文本不出现任何品牌名或发行版平台名。
"""

from __future__ import annotations

from dataclasses import dataclass

TIER_CORE_TOP25 = "core_top25"
TIER_EXTENDED = "extended"
VALID_TOOL_TIERS = (TIER_CORE_TOP25, TIER_EXTENDED)

CORE_GROUP_NET_RECON = "net_recon"
CORE_GROUP_VULN_EXPLOIT = "vuln_exploit"
CORE_GROUP_INTRANET_AD = "intranet_ad"
CORE_GROUP_TUNNEL_IO = "tunnel_io"
CORE_GROUP_CRACK_REV = "crack_rev"

CORE_GROUP_SPECS: tuple[tuple[str, str], ...] = (
    (CORE_GROUP_NET_RECON, "网络测绘"),
    (CORE_GROUP_VULN_EXPLOIT, "漏洞库与重型利用"),
    (CORE_GROUP_INTRANET_AD, "企业内网/AD"),
    (CORE_GROUP_TUNNEL_IO, "隧道与交互"),
    (CORE_GROUP_CRACK_REV, "算力/抓包/逆向"),
)
VALID_CORE_GROUPS = tuple(key for key, _ in CORE_GROUP_SPECS)

PROFILE_HYBRID = "hybrid"
PROFILE_WEB_API = "web_api"
PROFILE_INTRANET_AD = "intranet_ad"
VALID_SCENARIO_PROFILES = (
    PROFILE_HYBRID,
    PROFILE_WEB_API,
    PROFILE_INTRANET_AD,
)


@dataclass(frozen=True)
class ToolEntry:
    """一条工具目录项。name 是主命令名(首选探测键);package 为 None 时与 name 同名。"""

    name: str
    summary: str  # 一句话用途
    usage: str  # 常用非交互/JSON flag 提示(一句话为止)
    package: str | None = None  # apt 主包名;None 表示与命令名相同
    aliases: tuple[str, ...] = ()  # 兼容备选可执行入口名(如 *.py / httpx-toolkit)
    extra_packages: tuple[str, ...] = ()  # 兼容备选 apt 包名(如 python3-impacket)
    tier: str = TIER_EXTENDED  # "core_top25" | "extended"
    core_group: str | None = None  # core_top25 所属 5 维高壁垒分组

    def __post_init__(self) -> None:
        if self.tier not in VALID_TOOL_TIERS:
            raise ValueError(f"非法工具层级: {self.tier!r}")
        if self.tier == TIER_CORE_TOP25:
            if self.core_group not in VALID_CORE_GROUPS:
                raise ValueError(
                    f"core_top25 工具 {self.name!r} 缺少合法 core_group: "
                    f"{self.core_group!r}"
                )
        elif self.core_group is not None:
            raise ValueError(
                f"extended 工具 {self.name!r} 不应设置 core_group: "
                f"{self.core_group!r}"
            )

    @property
    def probe_names(self) -> tuple[str, ...]:
        """可执行入口探测顺序:主命令名优先,其后依次为去重别名。"""
        names: list[str] = [self.name]
        for alias in self.aliases:
            if alias and alias not in names:
                names.append(alias)
        return tuple(names)

    @property
    def probe_packages(self) -> tuple[str, ...]:
        """apt 包探测顺序:主包名优先,其后依次为去重扩展包名。"""
        primary = self.package or self.name
        pkgs: list[str] = [primary]
        for pkg in self.extra_packages:
            if pkg and pkg not in pkgs:
                pkgs.append(pkg)
        return tuple(pkgs)


@dataclass(frozen=True)
class ToolGroup:
    """一个工具分组。key 供阶段优先裁剪或场景加权选用。"""

    key: str
    title: str
    tools: tuple[ToolEntry, ...]


TOOL_CATALOG: tuple[ToolGroup, ...] = (
    ToolGroup(
        key="recon",
        title="信息收集",
        tools=(
            ToolEntry(
                "nmap",
                "端口服务扫描",
                "-sV -oX out.xml <IP>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_NET_RECON,
            ),
            ToolEntry(
                "masscan",
                "高速全端口扫",
                "--rate=5000 -p1-65535 -oJ out.json <CIDR>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_NET_RECON,
            ),
            ToolEntry("rustscan", "快速端口扫并把结果交 nmap", "-a <IP> -- -sV"),
            ToolEntry("naabu", "轻量端口扫描", "-host <IP> -p -"),
            ToolEntry("arp-scan", "二层 ARP 主机发现", "--localnet"),
            ToolEntry("netdiscover", "ARP 主动/被动主机发现", "-r <网段>"),
            ToolEntry("fping", "批量 ICMP 存活探测", "-g <网段>"),
            ToolEntry("hping3", "手工构造包探测/防火墙测试", "-S -p 80 <IP>"),
            ToolEntry("theharvester", "OSINT 收集邮箱与子域", "-d <域> -b all"),
            ToolEntry("sublist3r", "子域枚举", "-d <域>"),
            ToolEntry("amass", "深度资产与子域枚举", "enum -d <域>"),
            ToolEntry(
                "subfinder",
                "被动子域枚举",
                "-d <DOMAIN> -silent -json",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_NET_RECON,
            ),
            ToolEntry("assetfinder", "子域抓取", "--subs-only <域>"),
            ToolEntry("dnsrecon", "DNS 记录与区域传送尝试", "-d <域> -t axfr"),
            ToolEntry("dnsenum", "DNS 枚举", "<域>"),
            ToolEntry("fierce", "DNS 爆破枚举", "--domain <域>"),
            ToolEntry("whois", "域名注册信息查询", "<域>"),
            ToolEntry("dig", "DNS 查询", "@<DNS> <域> ANY", package="dnsutils"),
            ToolEntry("host", "简易 DNS 查询", "<域>", package="bind9-host"),
            ToolEntry("nslookup", "交互式 DNS 查询", "<域>", package="dnsutils"),
            ToolEntry("recon-ng", "OSINT 聚合框架", "marketplace install …"),
            ToolEntry("traceroute", "路由路径追踪", "<IP>"),
            ToolEntry("mtr", "实时链路诊断", "-rw <IP>"),
            ToolEntry(
                "snmpwalk", "SNMP OID 遍历", "-v2c -c public <IP>", package="snmp"
            ),
            ToolEntry("onesixtyone", "SNMP 团体串爆破", "-c <字典> <IP>"),
            ToolEntry("snmp-check", "SNMP 信息汇总", "<IP>", package="snmpcheck"),
            ToolEntry("enum4linux", "SMB/NetBIOS 全项枚举", "-a <IP>"),
            ToolEntry("enum4linux-ng", "enum4linux 现代重写", "-A <IP>"),
            ToolEntry("smbmap", "SMB 共享与权限枚举", "-H <IP>"),
            ToolEntry("rpcclient", "RPC 空会话枚举", '-U "" -N <IP>'),
            ToolEntry("nbtscan", "NetBIOS 名称扫描", "<网段>"),
            ToolEntry(
                "ldapsearch",
                "LDAP 目录查询",
                "-x -H ldap://<IP> -b dc=…",
                package="ldap-utils",
            ),
            ToolEntry("smtp-user-enum", "SMTP 用户枚举", "-M VRFY -U <字典> -t <IP>"),
        ),
    ),
    ToolGroup(
        key="vuln",
        title="漏洞分析",
        tools=(
            ToolEntry("nikto", "Web 服务器漏洞扫描", "-h <URL>"),
            ToolEntry(
                "nuclei",
                "模板漏洞扫描",
                "-u <URL> -jsonl -silent",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_VULN_EXPLOIT,
            ),
            ToolEntry("wpscan", "WordPress 漏洞扫描", "--url <URL> -e vp,u"),
            ToolEntry("joomscan", "Joomla 漏洞扫描", "-u <URL>"),
            ToolEntry("droopescan", "Drupal 漏洞扫描", "scan drupal -u <URL>"),
            ToolEntry("lynis", "本机安全基线审计", "audit system"),
            ToolEntry(
                "searchsploit",
                "Exploit-DB检索",
                "--json <KW>",
                package="exploitdb",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_VULN_EXPLOIT,
            ),
            ToolEntry(
                "msfconsole",
                "渗透框架(PTY)",
                "-q -x '<CMD>;exit'",
                package="metasploit-framework",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_VULN_EXPLOIT,
            ),
            ToolEntry(
                "msfvenom",
                "载荷生成",
                "-p <PAY> LHOST=<IP> LPORT=<P> -f <FMT>",
                package="metasploit-framework",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_VULN_EXPLOIT,
            ),
            ToolEntry("msfdb", "框架数据库管理", "init"),
            ToolEntry("commix", "命令注入自动化", "-u <URL>"),
            ToolEntry("tplmap", "服务端模板注入利用", "-u <URL>"),
            ToolEntry("wafw00f", "WAF 识别", "<URL>"),
            ToolEntry("whatweb", "Web 技术栈指纹识别", "<URL>"),
            ToolEntry("wig", "Web 服务器信息收集", "<URL>"),
            ToolEntry("skipfish", "Web 主动安全扫描", "-o <目录> <URL>"),
            ToolEntry("wapiti", "Web 漏洞扫描", "-u <URL>"),
        ),
    ),
    ToolGroup(
        key="web",
        title="Web 测试",
        tools=(
            ToolEntry("gobuster", "目录/DNS/存储桶爆破", "dir -u <URL> -w <字典>"),
            ToolEntry("feroxbuster", "递归目录爆破", "-u <URL> -w <字典>"),
            ToolEntry(
                "ffuf",
                "Web路径参数fuzz",
                "-u <URL>/FUZZ -w <WL> -of json -o out.json",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_NET_RECON,
            ),
            ToolEntry("dirb", "经典目录爆破", "<URL> <字典>"),
            ToolEntry("wfuzz", "Web 模糊测试", "-w <字典> <URL>/FUZZ"),
            ToolEntry("katana", "深度爬虫", "-u <URL>"),
            ToolEntry("hakrawler", "轻量爬虫", "echo <URL> | hakrawler"),
            ToolEntry("gau", "历史 URL 收集", "<域>"),
            ToolEntry("waybackurls", "Wayback 历史 URL 收集", "<域>"),
            ToolEntry(
                "httpx",
                "HTTP探活与指纹",
                "-u <URL> -json -title -tech-detect",
                package="httpx-toolkit",
                aliases=("httpx-toolkit",),
                extra_packages=("httpx", "python3-httpx"),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_NET_RECON,
            ),
            ToolEntry("curl", "HTTP 请求瑞士刀", "-skv <URL>"),
            ToolEntry("wget", "下载与站点镜像", "-r -np <URL>"),
            ToolEntry(
                "sqlmap",
                "SQL注入利用",
                "-u '<URL>?id=1' --batch",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_VULN_EXPLOIT,
            ),
            ToolEntry("xsstrike", "XSS 检测与利用", "-u <URL>"),
            ToolEntry("dalfox", "XSS 扫描", "url <URL>"),
            ToolEntry("arjun", "隐藏参数发现", "-u <URL>"),
            ToolEntry("jwt_tool", "JWT 安全审计", "<token>", package="jwt-tool"),
            ToolEntry("burpsuite", "Web 代理测试平台(GUI)", "后台启动,代理 :8080"),
        ),
    ),
    ToolGroup(
        key="password",
        title="密码攻击",
        tools=(
            ToolEntry("hydra", "在线服务口令爆破", "-l <用户> -P <字典> <IP> ssh"),
            ToolEntry("medusa", "并行在线爆破", "-u <用户> -P <字典> -M ssh -h <IP>"),
            ToolEntry("ncrack", "网络认证爆破", "-U <用户表> -P <字典> ssh://<IP>"),
            ToolEntry("patator", "模块化爆破框架", "ssh_login host=<IP> …"),
            ToolEntry("crowbar", "RDP/SSH 密钥爆破", "-b rdp -s <IP>/32"),
            ToolEntry(
                "john",
                "CPU哈希破解",
                "--wordlist=<WL> <HASH>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_CRACK_REV,
            ),
            ToolEntry(
                "hashcat",
                "GPU哈希破解",
                "-m <M> -a 0 <HASH> <WL>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_CRACK_REV,
            ),
            ToolEntry("hashid", "哈希类型识别", "<哈希>"),
            ToolEntry("hash-identifier", "哈希类型识别(交互)", "直接运行粘贴哈希"),
            ToolEntry("name-that-hash", "哈希类型识别", "-t <哈希>"),
            ToolEntry("crunch", "按规则生成字典", "<最小> <最大> <字符集>"),
            ToolEntry("cewl", "爬网站生成定向字典", "-w out.txt <URL>"),
            ToolEntry("cupp", "社工画像字典生成", "-i 交互输入画像"),
            ToolEntry("fcrackzip", "ZIP 口令破解", "-D -p <字典> <文件>"),
            ToolEntry("pdfcrack", "PDF 口令破解", "-w <字典> <文件>"),
        ),
    ),
    ToolGroup(
        key="sniff",
        title="嗅探与逆向",
        tools=(
            ToolEntry(
                "tshark",
                "命令行抓包分析",
                "-r <PCAP> -Y <FLT> -T json",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_CRACK_REV,
            ),
            ToolEntry("tcpdump", "经典抓包", "-i any -nn port 80"),
            ToolEntry("wireshark", "GUI 抓包分析", "后台启动"),
            ToolEntry("ettercap", "MITM 嗅探框架", "-T -q -i <网卡>"),
            ToolEntry("bettercap", "现代 MITM 框架", "-iface <网卡>"),
            ToolEntry("mitmproxy", "HTTP 交互式 MITM 代理", "--listen-port 8080"),
            ToolEntry("responder", "LLMNR/NBT-NS 毒化收哈希", "-I <网卡>"),
            ToolEntry(
                "arpspoof", "ARP 欺骗", "-i <网卡> -t <目标> <网关>", package="dsniff"
            ),
            ToolEntry("dnsspoof", "DNS 应答伪造", "-i <网卡>", package="dsniff"),
            ToolEntry("urlsnarf", "HTTP URL 嗅探", "-i <网卡>", package="dsniff"),
            ToolEntry("tcpreplay", "pcap 流量重放", "-i <网卡> <pcap>"),
            ToolEntry("ngrep", "网络层 grep", "-i <网卡> <模式>"),
            ToolEntry(
                "aircrack-ng", "无线握手包破解", "<抓包文件>", package="aircrack-ng"
            ),
            ToolEntry(
                "airodump-ng", "无线抓包", "<监听网卡>", package="aircrack-ng"
            ),
            ToolEntry(
                "aireplay-ng",
                "无线帧注入",
                "--deauth 0 -a <BSSID>",
                package="aircrack-ng",
            ),
            ToolEntry("kismet", "无线侦测与告警", "直接运行"),
            ToolEntry("reaver", "WPS PIN 爆破", "-i <监听网卡> -b <BSSID>"),
            ToolEntry("mdk4", "无线压力/干扰测试", "<监听网卡> d"),
            ToolEntry(
                "r2",
                "逆向分析",
                "-q -A -c 'afl;iz' <BIN>",
                package="radare2",
                aliases=("radare2",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_CRACK_REV,
            ),
            ToolEntry("ghidra", "逆向分析平台(GUI)", "后台启动"),
            ToolEntry("gdb", "调试器(常配 gef/pwndbg 插件)", "-q <二进制>"),
            ToolEntry("objdump", "反汇编", "-d <二进制>", package="binutils"),
            ToolEntry("readelf", "ELF 结构查看", "-h -S <文件>", package="binutils"),
            ToolEntry("strings", "可打印字符串提取", "-a <文件>", package="binutils"),
            ToolEntry("binwalk", "固件分析与解包", "-Me <固件>"),
            ToolEntry("foremost", "文件雕刻恢复", "-i <镜像>"),
            ToolEntry("steghide", "图片隐写提取", "extract -sf <图片>"),
            ToolEntry(
                "exiftool",
                "文件元数据读取",
                "<文件>",
                package="libimage-exiftool-perl",
            ),
            ToolEntry("volatility3", "内存取证", "-f <镜像> windows.info"),
        ),
    ),
    ToolGroup(
        key="post",
        title="后利用",
        tools=(
            ToolEntry(
                "nc", "网络瑞士刀与监听", "-lvnp <端口>", package="netcat-openbsd"
            ),
            ToolEntry("ncat", "nc 增强版(支持 TLS)", "--ssl -lvnp <端口>"),
            ToolEntry(
                "socat",
                "双向转发/PTY监听",
                "TCP-L:<P>,fork TCP:<H>:<P>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_TUNNEL_IO,
            ),
            ToolEntry("rlwrap", "给哑 shell 补行编辑", "rlwrap nc …"),
            ToolEntry(
                "chisel",
                "HTTP反向隧道",
                "server -p 8080 --reverse",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_TUNNEL_IO,
            ),
            ToolEntry("sshuttle", "基于 SSH 的透明代理", "-r <用户>@<IP> <网段>"),
            ToolEntry(
                "proxychains4",
                "强制走代理链",
                "-q <CMD>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_TUNNEL_IO,
            ),
            ToolEntry(
                "evil-winrm",
                "WinRM交互会话",
                "-i <IP> -u <U> -p <P>",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_TUNNEL_IO,
            ),
            ToolEntry(
                "crackmapexec",
                "内网批量验证与执行",
                "smb <网段> -u <用户> -p <口令>",
            ),
            ToolEntry(
                "nxc",
                "内网协议枚举验证",
                "smb <CIDR> -u <U> -p <P>",
                package="netexec",
                aliases=("netexec",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "impacket-psexec",
                "SMB远程执行",
                "<D>/<U>:<P>@<IP>",
                package="impacket-scripts",
                aliases=("psexec.py",),
                extra_packages=("python3-impacket",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "impacket-wmiexec",
                "WMI半交互执行",
                "<D>/<U>:<P>@<IP>",
                package="impacket-scripts",
                aliases=("wmiexec.py",),
                extra_packages=("python3-impacket",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "impacket-secretsdump",
                "远程凭据导出",
                "<D>/<U>:<P>@<IP>",
                package="impacket-scripts",
                aliases=("secretsdump.py",),
                extra_packages=("python3-impacket",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "impacket-GetUserSPNs",
                "Kerberoasting",
                "<D>/<U>:<P> -request",
                package="impacket-scripts",
                aliases=("GetUserSPNs.py",),
                extra_packages=("python3-impacket",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "impacket-GetNPUsers",
                "AS-REP Roasting",
                "<D>/ -usersfile <F> -no-pass",
                package="impacket-scripts",
                aliases=("GetNPUsers.py", "getNPUsers.py"),
                extra_packages=("python3-impacket",),
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry(
                "bloodhound-python",
                "AD图谱CLI采集",
                "-d <D> -u <U> -p <P> -c All --zip",
                package="bloodhound.py",
                tier=TIER_CORE_TOP25,
                core_group=CORE_GROUP_INTRANET_AD,
            ),
            ToolEntry("bloodhound", "AD 攻击路径图谱(GUI)", "后台启动,配 SharpHound"),
            ToolEntry("mimikatz", "Windows 凭据提取", "上传目标侧执行"),
        ),
    ),
    ToolGroup(
        key="report",
        title="报告与证据",
        tools=(
            ToolEntry("eyewitness", "批量 Web 截图取证", "--web -f <URL 列表>"),
            ToolEntry("gowitness", "快速批量截图", "file -f <URL 列表>"),
            ToolEntry("cutycapt", "单页截图", "--url=<URL> --out=<png>"),
            ToolEntry("pipal", "口令分布统计分析", "<字典文件>"),
            ToolEntry("dradis", "报告协作平台", "后台启动"),
            ToolEntry("faraday", "漏洞管理与协作平台", "后台启动"),
            ToolEntry("cherrytree", "结构化富文本笔记", "后台启动"),
            ToolEntry("keepassxc", "密码库管理(GUI)", "后台启动"),
        ),
    ),
)

_CORE_GROUP_TOOL_ORDER: dict[str, tuple[str, ...]] = {
    CORE_GROUP_NET_RECON: ("nmap", "masscan", "ffuf", "httpx", "subfinder"),
    CORE_GROUP_VULN_EXPLOIT: (
        "nuclei",
        "sqlmap",
        "searchsploit",
        "msfconsole",
        "msfvenom",
    ),
    CORE_GROUP_INTRANET_AD: (
        "nxc",
        "impacket-secretsdump",
        "impacket-psexec",
        "impacket-wmiexec",
        "impacket-GetUserSPNs",
        "impacket-GetNPUsers",
        "bloodhound-python",
    ),
    CORE_GROUP_TUNNEL_IO: ("chisel", "proxychains4", "socat", "evil-winrm"),
    CORE_GROUP_CRACK_REV: ("hashcat", "john", "tshark", "r2"),
}


def _build_core_top25_catalog() -> tuple[ToolGroup, ...]:
    by_name = {
        entry.name: entry
        for group in TOOL_CATALOG
        for entry in group.tools
        if entry.tier == TIER_CORE_TOP25
    }
    groups: list[ToolGroup] = []
    for key, title in CORE_GROUP_SPECS:
        ordered_names = _CORE_GROUP_TOOL_ORDER[key]
        tools = tuple(by_name[name] for name in ordered_names if name in by_name)
        extras = tuple(
            entry
            for group in TOOL_CATALOG
            for entry in group.tools
            if entry.tier == TIER_CORE_TOP25
            and entry.core_group == key
            and entry.name not in ordered_names
        )
        groups.append(ToolGroup(key=key, title=title, tools=tools + extras))
    return tuple(groups)


def _build_extended_catalog() -> tuple[ToolGroup, ...]:
    groups: list[ToolGroup] = []
    for group in TOOL_CATALOG:
        ext_tools = tuple(e for e in group.tools if e.tier == TIER_EXTENDED)
        if ext_tools:
            groups.append(ToolGroup(key=group.key, title=group.title, tools=ext_tools))
    return tuple(groups)


#: Top 25 高壁垒核心工具目录(单一事实源,直接派生自 TOOL_CATALOG)。
CORE_TOP25_CATALOG: tuple[ToolGroup, ...] = _build_core_top25_catalog()

#: 扩展诊断工具目录(供 foam doctor 排障与全量盘点,不进入默认 2KB prompt 地图)。
EXTENDED_CATALOG: tuple[ToolGroup, ...] = _build_extended_catalog()
