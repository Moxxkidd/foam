# 企业内网 AD / Kerberos / SMB 避坑参考

> 聚焦内网协议常见坑点、工具双入口、账户锁定红线与实体关系落库(非固定流程)。

## 常见误判与避坑

- **Kerberos 时钟偏移(`KRB_AP_ERR_SKEW`)**：域控与攻击机时间差超过 5 分钟会导致 TGT/TGS 请求全部报错；遇此错误先核对目标 SMB/HTTP/NTP 时间差，避免误判凭据无效。
- **工具入口名差异**：Kali/Debian 环境下 Impacket 工具常以 `impacket-secretsdump` / `impacket-GetUserSPNs` / `impacket-psexec` / `impacket-smbclient` 形式存在，部分环境则带 `.py` 后缀；先用 `command -v` 核实入口。
- **避免触发域策略锁账号**：在未摸清密码策略(锁定阈值/观察窗口)前，严禁对域用户直接高并发爆破；优先验证空会话、SMB 签名状态、SPN/AS-REP 可枚举性、共享权限与已获凭据横向复用。
- **SMB 签名与中继边界**：仅当目标明确 `signing:False` 时才存在 SMB 中继条件；区分 `READ`/`WRITE` 共享权限与真正可执行远程命令的管理员权限(`Pwn3d!`)。
- **`protected` 模式能力边界**：若处于 `protected` 模式，无 `CAP_NET_RAW`/二层广播嗅探(Responder/ARP 欺骗)与未授权入站端口，聚焦 TCP 单播枚举与合法出站协议操作。

## 证据与协作纪律

- 识别到的主机、开放端口、共享/域对象与凭据及时通过 `state_add_host` / `state_add_port` / `state_add_cred` 入库，并把新发现的内网主机拆成看板任务卡供其他子代理并行推进。
- 原始凭据/哈希只在受管索引与 `loot/`（立即 `state_add_loot`）留存，不在看板备注或对话中扩散明文。
