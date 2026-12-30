# Web/API 认证与越权审计避坑参考

> 聚焦对象级/功能级鉴权差分、会话与令牌边界、CORS 与路由解析差异(非固定流程)。

## 常见误判与避坑

- **伪 200 / SPA 回退页**：单页应用常对未知路径或未授权 API 返回 `HTTP 200` + `index.html`，判断接口存在或鉴权绕过必须核对 `Content-Type`、JSON 结构与真实业务字段，而非只看状态码。
- **BOLA / IDOR 必做双身份对照**：仅看到他人 ID 返回非空数据不足以成立，须对比同一请求在「无鉴权」「低权账号 A」「目标资源所属账号 B」下的真实响应差异，并排除本就公开的只读字段。
- **JWT 与令牌校验陷阱**：
  - 修改 Header/Payload 后若服务端仍返回相同内容，先确认该端点是否根本未启用鉴权(对照去掉 `Authorization` 头的结果)；
  - 检查 `kid` / `jku` / `alg` 异常行为时留意网关与后端双层解析差异与时钟偏移(`exp`/`nbf`)。
- **CORS 误报**：响应含 `Access-Control-Allow-Origin: *` 但**不含** `Access-Control-Allow-Credentials: true` 时，浏览器不会携带 Cookie；仅在反射任意 `Origin` 且同时允许凭据、或泄露敏感非公开响应时才构成高风险。
- **内容类型与方法覆盖**：验证权限切面时留意 `GET`/`HEAD`/`OPTIONS`/`POST`/`PUT`/`PATCH`、尾部斜杠、大小写及 `application/json` vs `application/x-www-form-urlencoded` 路由绑定差异。

## 证据与协作纪律

- 临时构造脚本一律放进自己的 `$FOAM_SCRATCH_DIR`；发现的敏感口令/令牌只登记进 `state_add_cred`（不向对话回显明文）。
- 重要发现登记 `state_add_vuln`（`verification_status="unverified"`）并附带落盘响应证据路径，同时更新看板任务卡。
