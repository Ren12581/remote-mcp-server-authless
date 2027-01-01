# 阅境移动 OAuth 持久授权（独立未部署候选）

## 实际根因和选择

固定现有根服务源码 `52ef86c77f1ed0b70efed0ee266354134357af1d`，移动边界候选 `04372285601b0dadbfda9887c2c3d9f759c06312`。Render 已授权的 My Workspace 内原 `zlib-private-mcp` 为 Free Docker 服务，无持久磁盘；工作空间无 Render Postgres/Key Value。该服务现存环境变量名称中没有移动专用数据库/持久 OAuth 设置。未读取任何环境变量值或其他项目的凭证及数据。

[Render Free 官方文档](https://render.com/docs/free)：免费实例休眠、重启、重部署丢失本地文件；免费实例不能挂持久磁盘，免费 PostgreSQL 30 天过期。它不是长期授权存储。固定 `mcp-stdio 0.46.11` 的已安装真实源码 `server.py::_OAuthProvider`：文件与内置 Firestore 同步快照虽能正常序列化七类状态，但运行时持久写失败都会软失败继续接受内存凭证；Firestore 使用 nonce+合并快照，并非在同一个跨进程事务中运行兑换/轮换/校验。不能只异步备份 JSON，不能让旧进程用失效快照恢复轮换后的凭证。

本方案仅为**独立移动授权服务器**创建一行事务状态，沿用固定上游真正的 DCR、授权码、PKCE S256、refresh、replay tombstone、client/issuer/resource 检查，不自行设计新的 JWT/无状态 refresh。原根 ChatGPT/Dot 授权、原 token 文件、原 zlib 账户和进程不动。

## 安全实现

- 专用 PostgreSQL schema/table 和最小运行时角色。完整七类 OAuth 快照用 AES-256-GCM 加密；随机 nonce，AAD 固定移动 issuer、版本、数据库 revision。服务端稳定32字节密钥不入 App、代码、日志或子进程环境。
- 每个 public register、authorize、token/refresh、revoke 入口在单次真实 PostgreSQL 事务中读取**最新**加密行（写用 `SELECT ... FOR UPDATE`）、解密/校验、运行上游完整行为、revision CAS 更新、确认 commit 后才返回 OAuth 结果。授权码消耗及签发在同一提交，refresh 轮换和新 pair 同一提交。不能以定时同步替代事务。
- 每次 access token 用户校验也读取最新已提交行；不接受上次缓存的授权。写失败、读失败、错误密钥、缺行全部失败关闭，无“内存续用”或临时文件 fallback。实际 HTTP 503 `temporarily_unavailable` 不带 invalid_token / invalid_grant。客户端应保留已加密的 token 等稍后重试，不能把存储/网络临时故障等同注销。
- 明确 mobile-only 的 issuer / resource / callback，拒绝不同 audience/回调；沿用已审前置 guard（其 DCR、严格表单、owner 验证等措施仍必需）。数据库连接强制 hostname 验证的 TLS（sslmode=verify-full、gssencmode=disable），固定单数据库，一行不开放公网 API。启动时根据 PostgreSQL 实际 catalog 检查 current_user/session_user 均为专用 runtime 角色，无 privileged 属性、INHERIT、其他角色 membership、数据库/schema/table owner、CREATE/TEMP/DDL/INSERT/DELETE、表级UPDATE或其它用户表权限；只允许目标 schema USAGE、目标 table SELECT 和 revision/payload 两列 UPDATE。每次读状态也校验当前连接身份。移动 token/revoke 表单严格校验单一 Content-Type、UTF-8、重复/编码重复键、非法转义、字段集合、必需值与长度，拒绝首值歧义。服务进程读取秘密后从 os.environ 删除，同时禁止同UID proc/ptrace暴露和 core dump；后端只读 metadata_proxy 子进程无数据库和加密密钥环境。
- 固定上游默认 refresh TTL **30 天**，每次正确 refresh 轮换得到新 pair；一致保留 10 秒并发宽限：旧 refresh 在宽限内拒绝而不伤害已成功轮换的 pair，宽限外真实重放撤整 family，撤销也同步持久。MCP session 本身不持久（冷启动需要重新 initialize，与重新登录不是一回事）。极少的 commit 已成功但响应丢失可能需重新认证，不承诺永久有效的 refresh。
- 可选 RFC7009 风格移动 revoke 已实现并独立实测；默认不公告、不开放新 route，只有前置代理准确限制 /mobile/revoke、App断开流程同步设计且通过端到端测试后才设置 `MOBILE_OAUTH_ENABLE_REVOCATION=1`。独立运维命令 revoke-all 则原子清空**移动**状态，用户需要重新授权；不会触碰根发行者。
- 单行明文最多512 KiB（网络/内存与DB上限），真正数据库只写密文，行权限不许 DELETE/TRUNCATE。每次连接限时 8秒，行锁等待 5秒，语句限时 10秒，事务不包住第三方书库工具请求；无后台轮询/保活/自动重试，避免免费额度异常消耗。

## 唯一需要的用户授权与实际部署差异

**新建专供阅境移动 OAuth 的独立 Neon 免费项目，不复用已有紫微斗数/其他服务数据库，不购买付费资源；允许将这一专用角色连接信息与独立稳定密钥安全设置于新移动 Render 服务。** 这是持久授权新增资源的一次决策。当前未部署、未新建账户项目、未使用真实账户，不能宣称远端已可长期使用。

1. 在 [Neon Console](https://console.neon.tech/app/projects) 确认账号为 Free、创建单独数据库/项目，选择接近 Render Singapore 的支持区域。创建无 CREATEROLE、CREATEDB、SUPERUSER、REPLICATION、INHERIT、BYPASSRLS/其他角色 membership 的专用 SQL 登录角色 `yuejing_mobile_oauth_runtime`（独立随机密码仅通过受保护方式填写，不进入 Git 或普通 chat）。用专用数据库 schema owner 单独执行 `schema.sql`，它撤销该专用数据库 PUBLIC 的 CREATE/TEMP 和 public schema CREATE；运行时角色从始至终只允许此 schema 的 USAGE、该行 SELECT、UPDATE(revision,payload)，不授予 INSERT 或 DDL。不要在已有项目共用数据库执行；如果预置扩展另外赋予普通角色用户表权限，先核实并收紧权限，不能为过门禁给宽权限。勿使用 Neon owner 或带 neon_superuser 的角色作为运行凭证。
2. 生成独立32字节随机密钥（Base64编码），只保存于受保护配置，不打印原值。在专用移动 Render 服务设置 secret 环境变量 `MOBILE_OAUTH_DATABASE_URL`（该单用途角色）、`MOBILE_OAUTH_STATE_KEY_B64`（同一个稳定密钥），同时保留已经独立验证的 `MOBILE_PUBLIC_ORIGIN`、`MOBILE_VERIFIED_CALLBACK`、`MOBILE_HOME`。不要把 DSN/密钥交给 APK。
3. 启动前在受保护的一次性环境中用独立的 schema 与 table owner 连接 `MOBILE_OAUTH_INIT_DATABASE_URL` 和同一密钥显式执行 `python3 durable_oauth.py init-store`；校验当前/会话用户均为实际 owner，不得为 runtime。重复执行幂等读取/核验，绝不覆写旧状态。owner URL **不放进正常 Render runtime 配置**（正常启动检测到 owner URL 即拒绝）。正常 serve 缺 row 时拒绝启动。**不得**把初始化变成每次冷启动自动重建表/row。
4. 独立移动 Docker 模板安装 `requirements-durable.txt`（mcp-stdio0.46.11 / psycopg[binary]3.3.2 / cryptography50.0.0），将本目录复制到 `/opt/yuejing-mobile/durable`，在已隔离的移动低权限UID下使用 `start-mobile-persistent.sh` 或等价 `python3 /opt/yuejing-mobile/durable/durable_oauth.py serve`。仍是127.0.0.1:8101、mobile issuer、owner认证、独立 HOME、固定后端只读 metadata_proxy、最多1 session/owner、600秒 idle与access TTL、131072请求大小。根服务原入口不改。
5. 先在真实新 Neon+移动 staging 重跑仅合成 OAuth 账号的读写/冷启动验收，检查原根服务不受影响；验证通过才为真实专属移动账户完成首次授权。移动 OAuth 可持续不等于 Z-Library 上游登录可持续：**上游 mobile HOME 同样易失**，必须通过另行授权的 mobile-only 会话安全恢复机制解决，绝不拷贝根 ChatGPT/Dot 会话。Neon 测试失败时停止，不自动付费。

[Neon官方免费计划](https://neon.com/docs/introduction/plans) 截至本次核查 $0，100 项目、每项目1 GB Postgres/100 CU-hours月/5 GB public transfer；[官方Scale to Zero](https://neon.com/docs/introduction/scale-to-zero) 免费 idle 5 分钟后休眠。该状态行最大密文约0.5MiB，典型个人授权数据远小于上限；不启用常驻保活。账户实际免费余量仍须创建前核对，Render 仍受原免费共享750小时/月约束，不购买/升级。双冷启动可能给首次请求增加等待，但不丢已提交授权。长时间不使用超过refresh TTL、主动撤销、密钥遗失、免费资源不可用或账户撤销仍可能要求重新登录。

## 本地实际验收（已运行，不是 SQLite/mock 数据库）

- 临时隔离本地官方 Debian PostgreSQL 17.12（解压官方 .deb，非全局安装）；Unix socket创建在环境被禁止，使用127.0.0.1专用端口、仅合成测试账户；实际 `fsync=on`、`synchronous_commit=on`。psycopg3.3.2 binary、cryptography50.0.0、真实已安装固定 mcp-stdio0.46.11。Python3.12 本地测试，生产 Python3.13 Docker build/真实Neon TLS仍待集成。无真实账户数据或外部书库访问；临时测试数据库已停止。
- 使用实际数据库连接，不替换事务/锁/CAS，独立进程/数据库重启用合成凭证 stdin 传给子进程，不写真实密钥或token任何仓库。
- 通过 10项：事务写触发器拒错仍回滚、显式client撤销和最小角色隔离、实际HTTP读故障503、缺 row/错误密钥拒绝、可选真实HTTP revoke200、注册和PKCE状态及实际 PostgreSQL+Python 新进程重启后轮换/重放撤family、两个并发gateway旧refresh只能一个成功、原独立JSON真实字节不变；新增实际DB独立owner bootstrap、runtime权能最小门禁（6种故意增授权后启动拒绝、实际DROP/CREATE/TEMP/INSERT失败），以及实际HTTP严格token/revoke表单（9个错误token请求400、3个错误revoke请求400、状态不变，然后正确轮换/revoke各200）。
- 原始测试输出（截取不含合成token的记录）：
  ```text
  test_db_write_failure_returns_no_tokens_and_rolls_back ... ok
  test_explicit_client_revocation_and_isolation ... ok
  test_http_db_outage_is503_not_invalid_token_or_grant ... [mcp-stdio] http: "GET /mobile/mcp HTTP/1.1" 503 -
  [mcp-stdio] http: "POST /mobile/token HTTP/1.1" 503 -
  ok
  test_missing_and_foreign_ciphertext_fail_closed_no_overwrite ... ok
  test_optional_http_revocation_matches_advertised_endpoint ... [mcp-stdio] http: "POST /mobile/revoke HTTP/1.1" 200 -
  ok
  test_restart_rotation_and_reuse_revokes_durable_family ... ok
  test_runtime_role_gate_owner_bootstrap_and_elevation ... ok
  test_strict_mobile_token_and_revoke_http_forms_no_state_mutation ... [9条 token 400，随后有效 token 200；3条 revoke 400，随后有效 revoke 200]
  ok
  test_two_overlapping_server_instances_cannot_rotate_twice ... ok
  test_unrelated_legacy_issuer_file_is_untouched ... ok
  Ran 10 tests in 2.618s

  OK
  waiting for server to shut down.... done
  server stopped
  ```
- 本次实际运行文件 SHA-256：`durable_store.py` 42f0d505e2f6b7bc500953f95177bd7e0fc5fb3e7f8a0e1c0a9fd17428870d48；`durable_oauth.py` 15e2e40925bb8dc553126ac634abbe34ae470135aa72063e709d4d58bee9b3ac；`schema.sql` 0f6d64f583244d624495bbe4bd1df1e72aed404ea55cbb5b4081bbcd5e73e361；`test_durable_oauth.py` 6e54880f5e801577ac3c9b22d12ab7299f10158038b07bd4ce8ad0d8d6e76004。
- Pinned provider private helper points are intentionally guarded by exact package version and format version. In a future gateway upgrade recheck serialization, request-lock boundaries, replay semantics and HTTP handlers; run all tests before integration. The built-in Firestore/file code is not changed. 
