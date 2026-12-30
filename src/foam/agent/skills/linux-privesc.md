# Linux 交互式提权与会话管理避坑参考

> 聚焦低噪音只读枚举、容器与宿主机边界辨识及 PTY 会话交接纪律(非固定流程)。

## 常见误判与避坑

- **先辨识容器/命名空间边界**：拿到 shell 后先核对 `id`、`/proc/1/cgroup`、挂载表与网络命名空间，避免把容器内 `root` 误判为宿主机权限，也避免遗漏挂载卷、宿主机 socket 或能力(`CapEff`)。
- **只读枚举优先、减少破坏性写入**：核对 `sudo -l`、SUID/SGID、Linux Capabilities(`getcap`)、定时任务(`/etc/crontab`、systemd timers)、可写服务单元/脚本、环境变量与本机监听端口(`ss -tulnp`)；不在目标机随意覆盖系统文件或留下持久后门。
- **PTY 会话交互要点**：
  - 交互式 shell、SSH、`su`/`sudo` 或 `msfconsole` 使用 `session_open` / `session_send` / `session_read`；
  - 读取输出时优先给 `wait_pattern` 匹配提示符或完成标记，避免盲等或截断；
  - 拿到高价值交互通道后若需主代理接管，必须显式调用 `session_handoff(session_id, "main", note=...)`，切勿在未移交前假设主代理能直接操作你的独占会话。

## 证据与协作纪律

- 关键战利品文件（如脱敏后的证明快照）写入 `loot/` 后立刻调用 `state_add_loot` 登记。
- 任何需要汇总到全局笔记的结论，通过 `board_update` 与 `state_add_note`/`state_add_vuln` 回传主代理，严禁修改 `ENGAGEMENT.md`。
