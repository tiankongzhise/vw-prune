# vw-prune

<p align="left"><img src="assets/vw-prune.png" alt="vw-prune icon" width="96" height="96"></p>

一个纯 Go（无外部 CLI 依赖）实现的单文件静态二进制工具，提供 **CLI 与内嵌 WebUI 双模式**，用于 Vaultwarden / Bitwarden 个人文件夹与条目名称的最小解密、按路径前缀或正则进行**级联匹配**，并执行批量**软删除 / 硬删除**。

> 当前状态：**功能已完整实现并通过单元测试与真实实例只读验证**。支持传统 V1 加密（Type 2 `AES-CBC-HMAC`）与 Bitwarden/Vaultwarden 现代 V2 加密（Type 7 `COSE_Encrypt0`、`XAES-256-GCM`、`XChaCha20-Poly1305`、`A256GCM` 用户密钥以及 V2 `SealedCipherBlob` 条目信封）。仓库启用 GitHub Actions CI，采用“功能分支 → PR → CI 通过 → 合并 main”的协作流程。

## 形态修正（本分支新增：登录认证、加密机密存储与二级密码）

为尽量消除明文保存密钥，WebUI 与机密管理流程已调整为：

1. **`.env` 仅保存本地加密密钥（推荐自动生成）**：首次运行 `--web` 时若 `.env` 缺少 `VW_PRUNE_ENC_KEY`，程序会以 `crypto/rand` 生成 256 位随机密钥并写回 `.env`（权限 `0600`，永不打印密钥内容）。密钥与密文分离存放，**不会存入 SQLite**；也不会由登录密码/二级密码派生（原因见下方「密钥放置决策」）。
2. **WebUI 登录 + 默认密码强制修改**：首次启动默认登录密码为 `admin`（数据库仅存 PBKDF2-SHA256 哈希，60 万次迭代）。使用 `admin` 登录后，服务端强制要求立即修改密码（`must_change_password` 门禁拦截所有其他接口），未修改前无法预览或删除；新密码至少 8 位且不能仍为 `admin`。登录会话令牌仅存在于浏览器 JS 内存中（`X-Auth-Token` 请求头），不写 Cookie/localStorage/URL。
3. **机密信息改为在 WebUI 填写并按字段分类存储**：连接配置（`host`、`grant_type`、`scope`、`client_id`、`email`、`TargetName`）以明文存入本地 SQLite（`credentials_config` 表，属于非机密配置）；真正的机密字段用 `.env` 中的密钥以 **AES-256-GCM**（随机 nonce + 字段 AAD 绑定）加密后存入同一张表：`client_secret` 始终加密存 SQLite；主密码在「SQLite 模式」下加密存 SQLite，在「Windows 凭据管理器模式」下改为写入指定 `TargetName` 的 Windows 通用凭据（`UserName`=邮箱，`CredentialBlob`=UTF-16LE 主密码，通过 `advapi32.dll` 的 `CredWriteW` 写入），此时 SQLite 完全不保存主密码（也不保存其密文）。所有机密字段保存后永不回显。详见「配置与凭据 → 数据存放位置」。
4. **二级密码（删除确认专用）**：登录后须在「设置 → 二级密码」中设置独立二级密码（至少 8 位，PBKDF2-SHA256 哈希存储）。WebUI 执行任何软/硬删除时，服务端在消耗一次性预览票据之前校验二级密码；输错不会作废预览票据，但连续 5 次失败会锁定 1 分钟。CLI 真实删除同样必须提供 `--secondary-password`（或环境变量 `VW_PRUNE_SECONDARY_PASSWORD`，或在终端交互输入）。

### 密钥放置决策：为什么选「`.env` 自动生成随机密钥 + SQLite 存密文」

| 方案 | 结论 | 原因 |
| :--- | :--- | :--- |
| **`.env` 自动生成 256 位随机密钥（采用）** | ✅ | 密钥与密文分文件存放，单独泄露/拷贝 `vw-prune.db` 无法解密机密；随机 256 位密钥强度远高于任何人类密码，离线爆破不可行；改登录密码/改二级密码无需重新加密机密；CLI 与 WebUI 共用同一套机密存储，CLI 预览无需输入 WebUI 登录密码。 |
| 密钥存进 SQLite | ❌ | 密钥和密文同库，数据库文件一旦被备份/复制/同步泄露即等于明文泄露，加密失去意义。 |
| 用登录密码派生密钥（无 `.env` 密钥） | ❌ | 首次默认密码是公开的 `admin`；人类密码熵低，DB 泄露后易被离线字典攻击；修改登录密码必须重加密全部机密，忘记密码则机密永久丢失；CLI 也必须先输入 WebUI 登录密码才能解密。 |
| 用二级密码派生密钥 | ❌ | 二级密码职责是「删除确认」，与存储加密解耦才能独立轮换；用户可能先填机密、后设二级密码，存在顺序依赖；同样面临人类密码熵低与忘记即丢失的问题。 |

> 注意：`.env` 中的 `VW_PRUNE_ENC_KEY` 是解密 SQLite 机密的唯一钥匙，请确保 `.env` 不被提交（已在 `.gitignore` 中）并妥善备份；若丢失该文件，需在 WebUI 中重新填写机密信息。如果本机存在其他可读取你用户目录文件的恶意程序，应依赖操作系统账户隔离/磁盘加密（BitLocker 等）保护 `.env` 与 `vw-prune.db`。

## 功能与范围

- **最小解密链路**：仅需 OAuth `access_token` 调 API，配合仅在内存中使用的 `email` + `masterPassword` 派生密钥，解密个人文件夹名与条目名。
- **V1 / V2 双格式兼容**：
  - V1：`profile.key` 解出 64 字节 `UserKey`（前 32B `enc`、后 32B `mac`），文件夹与条目名为 `2.iv|ct|mac`。
  - V2：`profile.key` 解出 CBOR `CoseKey`（对称密钥在标签 `-1`，支持 `XAES-256-GCM (-70010)`、`XChaCha20-Poly1305 (-70000)`、`A256GCM (3)`）；文件夹与直连名称为 Type 7 `COSE_Encrypt0`；现代条目（`name` 为空）通过 `key` 与 `data` 中的 `SealedCipherBlob` 信封逐层解包出条目名称。
- **内嵌 WebUI**：启动本地回环服务后，直接在浏览器中查看凭据就绪状态、输入匹配条件、预览匹配结果（Dry-Run）并确认执行软/硬删除；页面内嵌于二进制，不依赖外部 CDN 或前端构建链。
- **级联匹配**：支持按文件夹路径前缀（自动包含 `target + "/"` 下的子文件夹）或正则表达式筛选目标。
- **批量删除**：支持软删除（移入回收站）与彻底硬删除，自动分批并控制删除顺序。
- **默认安全防呆**：默认 Dry-Run 只读预览，必须显式确认后才发起写请求；默认跳过已在回收站的条目；**名称无法解密或格式异常的条目一律排除在删除计划之外**（分别统计组织条目跳过数与个人不可读条目跳过数）。

**明确裁剪（不实现）**：组织密钥 / RSA 私钥解密、附件、TOTP、完整 Bitwarden 客户端功能。组织条目（`organizationId != null`）若无法用个人 `UserKey` 解密名称，会计入 `skippedOrgCount` 并跳过。

## 安全模型（零知识架构）

Vaultwarden 为零知识端到端加密：`access_token` 只能鉴权 HTTP API，**无法解密密文**。解密必须在本地完成：

- `email` 与 `masterPassword` 仅用于在内存中派生 `MasterKey` -> `StretchedMasterKey` -> `UserKey`，**禁止落盘或打印日志**。
- 所有 `type == 2`（`AesCbc256_HmacSha256_B64`）密文**先做 HMAC-SHA256 常量时间验签**，验签失败立即报错（主密码错误会在解密 `profile.key` 时即被拦截）；Type 7 AEAD 密文全部经过认证标签校验与 AAD 绑定。
- `.env` 已被 `.gitignore` 忽略，切勿提交真实凭据。更多实现约束见 [AGENTS.md](AGENTS.md)。
- **WebUI 安全边界**：默认仅监听 `127.0.0.1`（本机回环），启动时生成随机会话令牌（通过 URL fragment 传递给页面，之后以请求头携带并常量时间校验）；登录后使用独立的内存会话令牌 `X-Auth-Token`，默认密码 `admin` 登录后强制立即改密；密码、密钥与 `access_token` 永不下发到浏览器；删除接口在服务端强制校验登录会话、`YES`、二级密码与一次性预览票据；前端渲染解密名称一律使用 `textContent` 防 DOM XSS。

## 配置与凭据

程序优先使用 WebUI 填写并加密保存的机密信息；也兼容旧版 `.env` + Windows 凭据管理器模式（作为回退）。

### 1. `.env`（本地加密密钥 + 可选旧版回退配置）

参考 [.env.example](.env.example) 创建本地 `.env`：

| 键名 | 说明 |
| :--- | :--- |
| `VW_PRUNE_ENC_KEY` | **本地机密加密密钥**（推荐留空，首次启动 `--web` 自动生成 64 位 hex 随机密钥并写回；也可自行填写 64 位 hex、32 字节 base64 或口令字符串）。用于对 SQLite 中保存的机密做 AES-256-GCM 加密，永不显示、永不入库 |
| `host` | （可选旧版回退）Vaultwarden 服务基础地址（`{BASE_URL}`，HTTPS，末尾不带 `/`） |
| `grant_type` | （可选旧版回退）OAuth2 授权类型，默认 `client_credentials` |
| `scope` | （可选旧版回退）OAuth2 scope，默认 `api` |
| `client_id` | （可选旧版回退）OAuth2 客户端 ID（个人 API Key 场景形如 `user.<uuid>`） |
| `client_secret` | （可选旧版回退）OAuth2 客户端密钥（**机密，禁止回显或提交**） |
| `target_name` | （可选旧版回退）Windows 凭据管理器中存放邮箱与主密码的**通用凭据（Generic Credential）目标名称** |

工具通过 `POST {host}/identity/connect/token` 获取 `access_token`。针对新版 Vaultwarden 服务端，客户端已内置以下兼容处理：

1. 除 `grant_type`、`client_id`、`client_secret`、`scope` 外，表单必须携带 **snake_case 设备字段** `device_identifier`（启动时生成的 UUIDv4）、`device_name`（`vw-prune`）、`device_type`（`8`），否则服务端报 `device_identifier cannot be blank`。
2. 所有 API 请求携带 **`Bitwarden-Client-Version: 2026.12.0`** 请求头（服务端强制最低客户端版本校验，版本过低返回 `invalid_client_version`）。
3. 客户端缓存 token 并按 `expires_in - 60s` 余量自动刷新，避免频繁请求 token 接口触发服务端 **HTTP 429 限流**。

### 2. WebUI 机密填写（推荐主路径）

登录 WebUI 后在「设置 → 机密信息」填写连接配置与凭据。各字段的实际存放位置如下：

| 数据项 | 存放位置 | 保存形式 |
| :--- | :--- | :--- |
| `host`、`grant_type`、`scope`、`client_id`、`email`、`TargetName` | 本地 SQLite `vw-prune.db`（`credentials_config` 表） | **明文**（连接配置，不属于机密） |
| `client_secret` | 本地 SQLite `vw-prune.db`（`client_secret_enc` 列） | **AES-256-GCM 密文**（密钥为 `.env` 中 `VW_PRUNE_ENC_KEY`；随机 nonce + 字段 AAD） |
| 主密码（SQLite 模式） | 本地 SQLite `vw-prune.db`（`master_password_enc` 列） | **AES-256-GCM 密文**（同上） |
| 主密码（Windows 凭据模式） | Windows 凭据管理器（指定 `TargetName`） | 系统凭据保护；**SQLite 不保存主密码，也不保存其密文** |
| 登录密码、二级密码 | 本地 SQLite `vw-prune.db`（`app_meta` 表） | PBKDF2-SHA256（60 万次迭代、随机盐）哈希，不可逆 |
| `VW_PRUNE_ENC_KEY` | 项目目录 `.env` 文件 | 明文 64 位 hex 随机密钥；**不写入 SQLite** |

「主密码存放位置」只影响主密码：`client_secret` 在任何模式下都以 `.env` 密钥加密存入 SQLite。

- **本地 SQLite 加密（默认）**：主密码与 `client_secret` 均以 `.env` 密钥加密后写入 `vw-prune.db`，数据库内不存在这两个字段的明文。
- **Windows 凭据管理器**：必须明确填写 `TargetName`。程序调用 `advapi32.dll!CredWriteW` 将 `UserName=email`、`CredentialBlob=UTF-16LE(master password)` 写入该通用凭据；此时主密码不写入 SQLite。若主密码留空则复用该 `TargetName` 下已有凭据（不会覆盖），并校验已有凭据 `UserName` 与所填邮箱一致。

> 若 `.env` 仍保留旧版明文机密字段（`client_secret`、`target_name` 等），它们仅作为 WebUI 尚未保存时的回退；WebUI 保存后程序优先使用 SQLite 中的配置。此时「设置 → 机密信息」的「数据实际存放在哪里？」区域会给出提示与 **「清除 .env 旧版明文机密字段」** 按钮：点击并确认后仅删除 `.env` 中的 `client_secret` 与 `target_name` 行，保留 `VW_PRUNE_ENC_KEY` 及其他配置行；未在 WebUI 保存完整配置前后端会拒绝清理，避免丢失回退配置。

### 3. Windows 凭据管理器（可选旧版回退或 WebUI Windows 凭据模式）

`target_name`（或 WebUI 填写的 `TargetName`）指向一条 Generic Credential：

- `UserName` 字段 = 登录邮箱（`email`）
- `CredentialBlob` = 主密码（`masterPassword`，Windows 下按 UTF-16LE 存储的字节，读取后去除末尾 NUL 并仅在内存中使用）

可通过 `cmdkey` 创建或更新（以下为占位符，请替换为你自己的值）：

```bat
cmdkey /generic:<target_name> /user:<your_email> /pass:<your_master_password>
```

## 技术方案摘要

### 依赖（Go 1.22+）

使用 Go 标准库、`golang.org/x/crypto`（`pbkdf2`、`argon2`、`hkdf`、`chacha20poly1305`）以及纯 Go SQLite 驱动 `modernc.org/sqlite`（无需 CGO，保持 `CGO_ENABLED=0` 单文件静态编译与跨平台交叉编译）。Windows 凭据读写使用标准库 `syscall` 调用 `advapi32.dll` 的 `CredReadW` / `CredWriteW` / `CredFree`，不引入额外第三方依赖。不依赖 `bw` CLI、`openssl` 等外部进程。

### API 清单

| 步骤 | HTTP 接口 | 认证 | 用途 |
| :--- | :--- | :--- | :--- |
| 0 | `POST {BASE_URL}/identity/connect/token` | 无（表单凭据） | 按 `.env` 配置获取并缓存 `access_token` |
| 1 | `POST {BASE_URL}/identity/accounts/prelogin` | 无 | 获取 `kdf`、`kdfIterations`、`kdfMemory`、`kdfParallelism` |
| 2 | `GET {BASE_URL}/api/sync` | Bearer Token | 拉取 `profile.key`、`folders[]`、`ciphers[]`（含 `key`、`data`） |
| 3 | `PUT {BASE_URL}/api/ciphers/delete` | Bearer Token | 软删除（进回收站），Body: `{"ids": ["..."]}` |
| 4 | `DELETE {BASE_URL}/api/ciphers` | Bearer Token | 彻底硬删除，Body: `{"ids": ["..."]}` |
| 5 | `DELETE {BASE_URL}/api/folders/{id}` | Bearer Token | 删除单个文件夹 |

### 密码学链路

1. **派生 `MasterKey`（32 字节）**：盐为 `strings.ToLower(strings.TrimSpace(email))`；`kdf == 0` 用 PBKDF2-SHA256；`kdf == 1`（Argon2id）用盐 `SHA256(emailSalt)`、内存参数 `kdfMemory * 1024`（MiB -> KiB）。
2. **HKDF-Expand 拉伸（64 字节）**：跳过 Extract，直接以 `masterKey` 为 PRK 调用 `hkdf.Expand(sha256.New, masterKey, info)`，`info` 分别为 `"enc"`（32 字节 `encKey`）与 `"mac"`（32 字节 `macKey`）。**禁止误用 `hkdf.New`**。
3. **解密 `UserKey`**：用 `(encKey, macKey)` 解密 `profile.key`，再经 `ParseUserKeyMaterial` 解析：
   - 64 字节 -> V1 `UserKey`（前 32B AES key，后 32B HMAC key）；
   - CBOR `CoseKey` map（可带尾部 PKCS#7 类填充字节，对称密钥在标签 `-1`，算法标签 `3`）-> V2 COSE 对称密钥。
4. **解密名称**：
   - **Type 2**：`2.{iv_b64}|{ct_b64}|{mac_b64}` -> HMAC-SHA256 常量时间验签 -> AES-256-CBC -> 严格 PKCS#7 去填充。
   - **Type 7**：`7.{base64(cose_encrypt0_cbor)}` -> 解析 3 元素 CBOR `COSE_Encrypt0` 数组 -> 构造 RFC 9052 AAD（`["Encrypt0", bstr(protected), bstr("")]`) -> 按算法解密（`XAES-256-GCM` 按 C2SP 规范用 CMAC 派生子密钥与 12B nonce 后走 AES-GCM；`XChaCha20-Poly1305`；`A256GCM`），nonce 取自 unprotected header 标签 `5`。若 protected header `content_type`（标签 `3`）为 `application/x.bitwarden.utf8-padded` 则去除文本填充。
   - **V2 `SealedCipherBlob`**（`ciphers[].name == ""`）：用 `UserKey` 解密 `ciphers[].key` 得到 64B 条目密钥 -> 用它解密 `data` JSON 里的 `wrapped_cek` 得到 CEK（CBOR `CoseKey`，通常为 `A256GCM`）-> 用 CEK 解密 `"7." + envelope` 并解析 CBOR 中的 `"name"`（支持顶层或 `content` 内层）。任一步失败即标记不可读并跳过删除。

### 级联匹配与删除顺序

- **子文件夹判定**：`folderName == target || strings.HasPrefix(folderName, target+"/")`（确保 `"work"` 不会误伤 `"workshop"`）。正则模式则对用户给出的正则编译后进行匹配。
- **回收站过滤**：默认忽略 `deletedDate != nil` 的条目，除非显式开启包含回收站选项。
- **不可读条目保护**：`NameDecrypted == false` 的条目绝不进入 `DeletePlan`（组织条目计入 `skippedOrgCount`，其余不可读条目计入 `skippedUnreadableCount`）。
- **分批与顺序**：Cipher 删除接口每批最多 **500** 个 ID；**先删 Ciphers，再删 Folders**；删除 Folders 时按路径深度（`/` 数量）**从深到浅**降序逐个调用 `DELETE /api/folders/{id}`。任一上游请求失败立即中止后续写操作并报告已完成计数。

## 构建与使用

环境要求：Go 1.22+（推荐最新稳定版）。跨平台纯 Go 静态编译（Windows 凭据读取在非 Windows 平台为编译兼容桩，运行读取凭据请在 Windows 上使用）：

```bash
# Windows 本机构建
go build -trimpath -o vw-prune.exe .

# Linux 交叉编译
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o vw-prune-linux .
```

### 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--list-folders` | `false` | 只读列出当前仓库所有解密后的个人文件夹及本级直接条目数（不做删除，不能与 `--target`/`--regex`/`--confirm` 同用） |
| `--target <路径>` | 空 | 目标文件夹路径前缀（与 `--regex` 互斥） |
| `--regex <正则>` | 空 | 按文件夹路径正则匹配（与 `--target` 互斥） |
| `--env-file <路径>` | `.env` | 指定 `.env` 文件路径 |
| `--db <路径>` | `vw-prune.db` | 本地 SQLite 数据库路径（保存登录/二级密码哈希与加密机密） |
| `--secondary-password <密码>` | 空 | CLI 真实删除所需的二级密码（也可用环境变量 `VW_PRUNE_SECONDARY_PASSWORD`；未提供时在终端提示输入） |
| `--include-deleted` | `false` | 包含已在回收站（`deletedDate != null`）中的条目 |
| `--hard` | `false` | 彻底硬删除（默认软删除移入回收站） |
| `--dry-run` | `true` | 仅预览；设为 `--dry-run=false` 时进入终端交互确认（输入精确 `YES`） |
| `--confirm` | `false` | 跳过 Dry-Run 与交互确认，直接执行删除（仍需二级密码校验） |
| `--web` | `false` | 启动内嵌 WebUI（不能与 `--target`/`--regex` 同用） |
| `--open-browser` | `false` | WebUI 启动后自动在系统默认浏览器中打开带令牌访问 URL（仅可与 `--web` 同用） |
| `--listen <addr>` | `127.0.0.1:0` | WebUI 监听地址（仅回环地址默认允许） |
| `--allow-remote-web` | `false` | 显式允许 WebUI 绑定非回环地址（危险，仅自用内网调试慎用） |

使用示例：

```bash
# 默认 Dry-Run：只打印将匹配的文件夹列表、条目总数和条目明文名称，不发起任何写请求
./vw-prune --target "工作/项目A/已归档"

# 正则匹配（同样默认 Dry-Run）
./vw-prune --regex "^工作/.*/临时"

# 不知道有哪些文件夹时，先只读列出全部文件夹路径和条目数
./vw-prune --list-folders

# 终端交互确认：显示预览后输入大写 YES 才执行软删除
./vw-prune --target "工作/项目A/已归档" --dry-run=false

# 非交互脚本执行软删除：显式 --confirm
./vw-prune --target "工作/项目A/已归档" --confirm

# 彻底硬删除（不可恢复，谨慎操作）
./vw-prune --target "工作/项目A/已归档" --hard --confirm
```

安全防呆规则：

1. 默认 `--dry-run=true`，不发起任何写请求。
2. 只有显式传入 `--confirm`，或 `--dry-run=false` 后在终端输入精确大写 `YES`（不接受 `yes`/`y`），才会进入删除确认。
3. **真实删除必须通过二级密码校验**（`--secondary-password` / `VW_PRUNE_SECONDARY_PASSWORD` / 终端交互输入；二级密码在 WebUI「设置 → 二级密码」中设置并仅存 PBKDF2 哈希）。校验失败直接报错退出且零写请求。
4. 默认排除已在回收站的条目，除非显式指定 `--include-deleted`。

### WebUI 模式

启动本地 WebUI 服务（与 CLI 共用同一套解密与删除核心代码）：

```bash
# 默认仅监听 127.0.0.1 并自动分配空闲端口
./vw-prune --web

# 如需指定端口（仍建议仅绑定 127.0.0.1）
./vw-prune --web --listen 127.0.0.1:18080
```

启动后终端会打印一个带会话令牌的本地地址（形如 `http://127.0.0.1:<port>/#token=...`），复制到本机浏览器打开即可。首次启动会自动生成 `.env` 加密密钥（若缺失）并初始化 SQLite 数据库；页面流程如下：

1. **登录与强制改密**：首次启动默认登录密码为 `admin`。使用 `admin` 登录后页面强制进入改密界面，必须设置至少 8 位的新登录密码（不能仍为 `admin`）才能继续；服务端同样拦截所有未改密会话。登录会话令牌仅保存在当前页面内存，可随时「退出登录」或「关闭服务」。
2. **页面分区**：顶部导航分为「清理工作台」与「设置」两个页面，避免单页过长。「设置」内再分为「机密信息」「登录密码」「二级密码」三个标签页；机密信息与密码属于低频操作，不占用常规工作台。
3. **机密信息配置（设置 → 机密信息）**：仅在首次使用或更换凭据时填写。页面直接展示「数据实际存放在哪里？」对照表与当前已保存状态；连接配置（host、grant_type、scope、client_id、email）明文存 SQLite，`client_secret` 始终用 `.env` 密钥加密存 SQLite，主密码可选择「本地 SQLite 加密」或「Windows 凭据管理器（必填 TargetName，SQLite 不保存主密码）」。保存后界面不回显任何机密；若检测到 `.env` 中仍保留旧版明文机密字段，会给出提示与「清除 .env 旧版明文机密字段」按钮（确认后仅删除 `.env` 的 `client_secret` 与 `target_name` 行）。
4. **密码设置（设置 → 登录密码 / 二级密码）**：可修改登录密码；设置或修改独立的二级密码（至少 8 位）。执行任何删除前必须先设置二级密码。
5. **工作台状态条**：工作台顶部仅显示精简状态：凭据是否就绪、主密码存放位置（SQLite 加密 / Windows 凭据 + SQLite 加密 / 旧版 .env 回退）、二级密码是否已设置、服务地址；未配置凭据或未设置二级密码时给出前往对应设置页的按钮，不显示任何密码。
6. **浏览文件夹与条件预览（Dry-Run）**：凭据就绪后自动从 Vaultwarden 只读同步并解密出全部个人文件夹（也可点「加载 / 刷新我的文件夹列表」手动刷新），显示每个文件夹路径与本级直接条目数，支持关键字实时筛选：
   - 点某行的 **「填入」**：把该文件夹路径填入匹配目标（前缀模式）；
   - 点某行的 **「预览」**：直接为该文件夹生成 Dry-Run 预览（自动级联包含子文件夹），并滚动到预览结果区域；仍然保持 Dry-Run 只读，不会直接执行删除。
   
   也可以在下方手动输入前缀或切换正则模式，选择是否包含回收站条目后点击预览。预览结果会列出命中的文件夹列表、条目总数、条目名称以及跳过的组织/不可读条目数。
7. **确认执行**：核对预览结果后，在页面确认框输入**二级密码**并输入精确大写 `YES` 后点击执行；后端依次强制校验登录会话、`YES` 文本、二级密码与一次性预览票据（默认 5 分钟 TTL、用后即焚防重放）后才真正分批调用上游删除接口。二级密码错误不会消耗预览票据，可修正后重试（连续失败 5 次锁定 1 分钟）。

### 桌面快捷方式（Windows 后台静默运行）与一键关闭

项目自带图标（`assets/vw-prune.ico`、`assets/vw-prune.png`，由 `scripts/generate_icon.py` 生成）以及桌面快捷方式生成脚本：

- **一键生成快捷方式（推荐）**：在仓库根目录双击 **`Create-DesktopShortcut.cmd`**（或在 PowerShell 中执行 `.\Create-DesktopShortcut.ps1` / 右键 `.ps1` →「使用 PowerShell 运行」）。
  - Windows 默认双击 `.ps1` 会打开记事本，因此额外提供了 `.cmd` 包装器自动以 `-ExecutionPolicy Bypass` 调用该脚本。
  - 脚本会自动执行 `go build -trimpath -ldflags="-s -w -H windowsgui" -o dist\vw-prune.exe .` 构建**无控制台子系统**的可执行文件，并在桌面（自动识别 OneDrive 桌面重定向）生成 **`vw-prune WebUI.lnk`**，图标指向 `assets/vw-prune.ico`，工作目录设为仓库根目录（确保读取到 `.env`）。
- **双击桌面快捷方式的效果**：后台静默启动本地 WebUI 服务，**不弹出任何黑窗口（cmd/powershell 窗口均不出现）**，并自动通过 Win32 `ShellExecuteW` 在默认浏览器中打开带 `#token=...` 的访问地址（令牌从内存直达浏览器，不写入任何临时文件）。
- **关闭后台服务**：在 WebUI 页面右上角点击 **「关闭服务」** 按钮（浏览器弹出确认提示，正在执行删除时该按钮禁用以防中断批次）。确认后：
  1. 前端调用受会话令牌与 Origin 双重保护的 `POST /api/web/shutdown`；
  2. 服务端立即作废并清空所有内存中的预览票据计划，向浏览器返回 `200 {"status":"shutting_down"}`，随后停止 HTTP 服务、清空会话中的密码与派生密钥内存并退出进程；
  3. 页面切换为「本地服务已安全关闭」提示，同时清空页面中已渲染的文件夹/条目列表与输入框。之后直接关闭浏览器标签页即可，无需去任务管理器结束进程。

脚本可选参数：`.\Create-DesktopShortcut.ps1 -NoBuild`（复用已有 `dist\vw-prune.exe` 仅重建快捷方式）、`-Launch`（创建后立即启动一次）。

## 项目结构

```text
.
├── main.go                            # CLI 入口、flag 解析、交互确认与 WebUI 生命周期
├── main_test.go                       # CLI 与 WebUI 启动/关闭集成测试
├── internal/
│   ├── config/                        # .env 解析、VW_PRUNE_ENC_KEY 自动生成与回写
│   ├── cred/                          # Windows CredReadW / CredWriteW 凭据读写（UTF-16LE）与跨平台桩
│   ├── store/                         # 本地 SQLite：默认 admin 哈希、二级密码哈希、AES-256-GCM 加密机密
│   ├── vault/                         # 核心：KDF、HKDF、Type 2 / Type 7、XAES、CBOR、CoseKey、CipherBlob、Client、匹配与删除
│   ├── webui/                         # 内嵌 WebUI HTTP 服务、登录会话/强制改密/二级密码门禁、安全中间件、一次性预览票据与静态资源
│   └── testutil/                      # 测试专用模拟 Vaultwarden（httptest，合成随机密钥）
├── .github/workflows/ci.yml           # GitHub Actions CI（测试 + 交叉编译 + ci-passed 汇总检查）
├── Create-DesktopShortcut.ps1 / .cmd  # 构建 -H windowsgui 静默版本并创建桌面快捷方式
├── assets/                            # 项目图标 vw-prune.ico / vw-prune.png
├── scripts/generate_icon.py           # 图标生成脚本（仅开发期生成静态资源，Go 不依赖 Pillow）
├── .env.example                       # 无真实值的 .env 模板
├── vaultwarden-go-minimal-decrypt-spec.md # 需求与规范（含第 7 节 WebUI、第 8 节 V2 实测补充规范）
└── AGENTS.md                          # 贡献者与 AI 代理工程约束
```

## 测试

```bash
# 常规测试
go test ./...

# 带竞态检测（本地 Windows 若默认 CGO_ENABLED=0，需显式开启）
CGO_ENABLED=1 go test -race -count=1 ./...

# 提交前静态检查
gofmt -l .
go vet ./...
```

测试全部基于 `internal/testutil` 的内存模拟服务与随机合成密钥，**严禁对真实生产 Vaultwarden 实例执行真实删除测试**。覆盖内容包括：HKDF-Expand 已知向量与 `hkdf.New` 区分、PBKDF2/Argon2id 派生、Type 2 往返与 MAC/CT/填充篡改拒绝、XAES-256-GCM 官方 C2SP 向量、Type 7 三种算法往返与篡改/错密钥/错 kid 拒绝、`CoseKey` 填充解析、V2 `SealedCipherBlob` 完整解包与不可读条目跳过保护、`EnsureToken` 缓存、500 分批与深度降序、上游失败早停、WebUI 鉴权/Origin/安全头/一次性票据与 `YES` 校验、CLI Dry-Run 默认行为；以及本分支新增的 `.env` 密钥自动生成与回写、SQLite 默认 `admin` 哈希与强制改密、登录/二级密码限流、机密 AES-256-GCM 加密落盘（原始 DB 文件不含明文）、Windows 凭据写入/复用与 TargetName 校验、删除前二级密码校验（WebUI 与 CLI）。

## CI 与分支协作规范（重要）

仓库已通过 `.github/workflows/ci.yml` 配置持续集成，包含以下 Jobs：

- `build-and-test`：在 `ubuntu-latest (Go 1.22)`、`ubuntu-latest (Go stable)`、`windows-latest (Go stable)` 矩阵上执行 `gofmt` 检查、`go mod tidy` 清洁度检查、`go vet`、测试（Linux 开启 `-race`）以及 `CGO_ENABLED=0` 构建。
- `cross-build`：`linux/amd64`、`windows/amd64`、`windows/arm64`、`darwin/arm64` 四个目标的 `CGO_ENABLED=0` 静态交叉编译。
- `ci-passed`：聚合上述两个 Job 结果的单一稳定状态检查（供分支保护规则使用）。

**Git 流程铁律：**

1. **严禁直接向 `main` 分支 commit 或 push。**
2. 所有开发一律切功能分支（如 `feat/...`、`fix/...`）。
3. 开发完成后 push **功能分支** 到远端（`origin` 对应仓库 `tiankongzhise/vw-prune`），然后创建 Pull Request（`base: main`）。
4. **必须等待 PR 的 CI 全部通过（`ci-passed` 为 success）后，才能将 PR merge 进 `main`。**
5. 若 CI 未通过，在功能分支上修复并追加提交、重新 push 触发检查，绝不可绕过 CI 合并。

## 相关文档

- [vaultwarden-go-minimal-decrypt-spec.md](vaultwarden-go-minimal-decrypt-spec.md)：完整需求与密码学最小实现规范（事实来源，含 V2 实测补充）。
- [AGENTS.md](AGENTS.md)：面向贡献者与 AI 编码代理的工程约束、凭据安全红线与验收清单。
