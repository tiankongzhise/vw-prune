# vw-prune

一个纯 Go（无外部 CLI 依赖）实现的单文件静态二进制工具，提供 **CLI 与内嵌 WebUI 双模式**，用于 Vaultwarden / Bitwarden 个人文件夹与条目名称的最小解密、按路径前缀或正则进行**级联匹配**，并执行批量**软删除 / 硬删除**。

> 当前状态：需求、密码学链路、WebUI 与安全规范已确定（见 `vaultwarden-go-minimal-decrypt-spec.md` 与 `AGENTS.md`），Go 核心代码处于待实现阶段。下文中的命令行参数为按规范约定的设计目标。

## 功能与范围

- **最小解密链路**：仅需 OAuth `access_token` 调 API，配合仅在内存中使用的 `email` + `masterPassword` 派生密钥，解密个人文件夹名与条目名。
- **内嵌 WebUI**：启动本地回环服务后，直接在浏览器中查看凭据就绪状态、输入匹配条件、预览匹配结果（Dry-Run）并确认执行软/硬删除；页面内嵌于二进制，不依赖外部 CDN 或前端构建链。
- **级联匹配**：支持按文件夹路径前缀（自动包含 `target + "/"` 下的子文件夹）或正则表达式筛选目标。
- **批量删除**：支持软删除（移入回收站）与彻底硬删除，自动分批并控制删除顺序。
- **默认安全防呆**：默认 Dry-Run 只读预览，必须显式确认后才发起写请求；默认跳过已在回收站的条目。

**明确裁剪（不实现）**：组织密钥 / RSA 私钥解密、附件、TOTP、完整 Bitwarden 客户端功能。组织条目（`organizationId != null`）若无法用个人 `UserKey` 解密，将跳过名称解密或仅按 `folderId` 归属参与过滤。

## 安全模型（零知识架构）

Vaultwarden 为零知识端到端加密：`access_token` 只能鉴权 HTTP API，**无法解密密文**。解密必须在本地完成：

- `email` 与 `masterPassword` 仅用于在内存中派生 `MasterKey` -> `StretchedMasterKey` -> `UserKey`，**禁止落盘或打印日志**。
- 所有 `type == 2`（`AesCbc256_HmacSha256_B64`）密文**先做 HMAC-SHA256 常量时间验签**，验签失败立即报错（主密码错误会在解密 `profile.key` 时即被拦截）。
- `.env` 已被 `.gitignore` 忽略，切勿提交真实凭据。更多实现约束见 [AGENTS.md](AGENTS.md)。
- **WebUI 安全边界**：默认仅监听 `127.0.0.1`（本机回环），启动时生成随机会话令牌（通过 URL fragment 传递给页面，之后以请求头携带并常量时间校验）；密码、密钥与 `access_token` 永不下发到浏览器；删除接口在服务端强制校验 `YES` 与一次性预览票据；前端渲染解密名称一律使用 `textContent` 防 DOM XSS。

## 配置与凭据

程序从 `.env` 与 Windows 凭据管理器（Credential Manager）读取所需机密信息，不需要把密码写进命令行参数或配置文件明文之外的额外副本。

### 1. `.env`（OAuth2 与服务地址）

参考 [.env.example](.env.example) 创建本地 `.env`：

| 键名 | 说明 |
| :--- | :--- |
| `host` | Vaultwarden 服务基础地址（`{BASE_URL}`，使用 HTTPS，末尾不带 `/`） |
| `grant_type` | OAuth2 授权类型，当前环境为 `client_credentials` |
| `scope` | OAuth2 scope，当前环境为 `api` |
| `client_id` | OAuth2 客户端 ID |
| `client_secret` | OAuth2 客户端密钥（**机密，禁止回显或提交**） |
| `target_name` | Windows 凭据管理器中存放邮箱与主密码的**通用凭据（Generic Credential）目标名称** |

工具通过 `POST {host}/identity/connect/token`（表单提交 `grant_type`、`client_id`、`client_secret`、`scope`）获取 `access_token`，后续 API 请求使用 `Authorization: Bearer {access_token}`。

### 2. Windows 凭据管理器（邮箱与主密码）

`.env` 中的 `target_name` 指向一条 Generic Credential：

- `UserName` 字段 = 登录邮箱（`email`）
- `CredentialBlob` = 主密码（`masterPassword`，Windows 下按 UTF-16LE 存储的字节，读取后去除末尾 NUL 并仅在内存中使用）

可通过 `cmdkey` 创建或更新（以下为占位符，请替换为你自己的值）：

```bat
cmdkey /generic:<target_name> /user:<your_email> /pass:<your_master_password>
```

> 若凭据内容在工具外通过 `cmdkey` 写入，其 blob 为 UTF-16LE 编码；实现时需正确处理编码并在用完后尽快清零内存缓冲区。

## 技术方案摘要

### 依赖（Go 1.22+）

仅使用 Go 标准库与官方扩展库 `golang.org/x/crypto`（`pbkdf2`、`argon2`、`hkdf`）。Windows 凭据读取使用标准库 `syscall` 调用 `advapi32.dll` 的 `CredReadW` / `CredFree`，不引入额外第三方依赖。不依赖 `bw` CLI、`openssl` 等外部进程。

### API 清单

| 步骤 | HTTP 接口 | 认证 | 用途 |
| :--- | :--- | :--- | :--- |
| 0 | `POST {BASE_URL}/identity/connect/token` | 无（表单凭据） | 按 `.env` 配置获取 `access_token` |
| 1 | `POST {BASE_URL}/identity/accounts/prelogin` | 无 | 获取 `kdf`、`kdfIterations`、`kdfMemory`、`kdfParallelism` |
| 2 | `GET {BASE_URL}/api/sync` | Bearer Token | 拉取 `profile.key`、`folders[]`、`ciphers[]` |
| 3 | `PUT {BASE_URL}/api/ciphers/delete` | Bearer Token | 软删除（进回收站），Body: `{"ids": ["..."]}` |
| 4 | `DELETE {BASE_URL}/api/ciphers` | Bearer Token | 彻底硬删除，Body: `{"ids": ["..."]}` |
| 5 | `DELETE {BASE_URL}/api/folders/{id}` | Bearer Token | 删除单个文件夹 |

### 密码学链路

1. **派生 `MasterKey`（32 字节）**：盐为 `strings.ToLower(strings.TrimSpace(email))`；`kdf == 0` 用 PBKDF2-SHA256；`kdf == 1`（Argon2id）用盐 `SHA256(emailSalt)`、内存参数 `kdfMemory * 1024`（MiB -> KiB）。
2. **HKDF-Expand 拉伸（64 字节）**：跳过 Extract，直接以 `masterKey` 为 PRK 调用 `hkdf.Expand(sha256.New, masterKey, info)`，`info` 分别为 `"enc"`（32 字节 `encKey`）与 `"mac"`（32 字节 `macKey`）。**禁止误用 `hkdf.New`**。
3. **解密 `UserKey`**：用 `(encKey, macKey)` 解密 `profile.key`，得到 **64 字节原始字节**，前 32 字节为 `userEncKey`，后 32 字节为 `userMacKey`。
4. **解密名称**：用 `(userEncKey, userMacKey)` 解密 `Folders[].name` 与 `Ciphers[].name`（格式 `2.{iv_b64}|{ct_b64}|{mac_b64}`：HMAC 验签 -> AES-256-CBC -> 严格 PKCS#7 去填充）。

### 级联匹配与删除顺序

- **子文件夹判定**：`folderName == target || strings.HasPrefix(folderName, target+"/")`（确保 `"work"` 不会误伤 `"workshop"`）。正则模式则对用户给出的正则编译后进行匹配。
- **回收站过滤**：默认忽略 `deletedDate != nil` 的条目，除非显式开启包含回收站选项。
- **分批与顺序**：Cipher 删除接口每批最多 **500** 个 ID；**先删 Ciphers，再删 Folders**；删除 Folders 时按路径深度（`/` 数量）**从深到浅**降序逐个调用 `DELETE /api/folders/{id}`。

## 构建与使用（规划）

构建静态二进制：

```bash
go build -o vw-prune .
```

使用约定：

```bash
# 默认 Dry-Run：只打印将匹配的文件夹列表、条目总数和条目明文名称，不发起任何写请求
./vw-prune --target "工作/项目A/已归档"

# 正则匹配（同样默认 Dry-Run）
./vw-prune --regex "^工作/.*/临时"

# 真实执行软删除：必须显式确认（或在终端交互提示中输入 YES）
./vw-prune --target "工作/项目A/已归档" --confirm

# 彻底硬删除（谨慎操作）
./vw-prune --target "工作/项目A/已归档" --hard --confirm
```

安全防呆规则：

1. 默认 `--dry-run` 开启，不发起任何写请求。
2. 只有显式传入 `--confirm`，或按交互提示输入精确的 `YES`，才会执行删除。
3. 默认排除已在回收站（`deletedDate != nil`）的条目，除非显式指定包含回收站。

### WebUI 模式（规划）

启动本地 WebUI 服务（与 CLI 共用同一套解密与删除核心代码）：

```bash
# 默认仅监听 127.0.0.1 并自动分配空闲端口
./vw-prune --web

# 如需指定端口（仍建议仅绑定 127.0.0.1）
./vw-prune --web --listen 127.0.0.1:18080
```

启动后终端会打印一个带一次性会话令牌的本地地址（形如 `http://127.0.0.1:<port>/#token=...`），复制到本机浏览器打开即可。页面分为三步：

1. **状态确认**：自动读取 `.env`（OAuth 参数与 `target_name`）和 Windows 凭据管理器，显示服务地址与凭据就绪状态（不显示、不回填任何密码）。
2. **条件预览（Dry-Run）**：输入文件夹路径前缀（或切换为正则模式），选择是否包含回收站条目（默认不含）、软删除或硬删除（默认软删除），点击“预览”查看将命中的文件夹列表、条目总数与条目名称。
3. **确认执行**：核对预览结果后，在页面确认框手动输入精确大写 `YES` 并点击执行；后端再次强制校验会话令牌、`YES` 文本与一次性预览票据后才真正分批调用上游删除接口。

浏览器标签页关闭即结束会话；WebUI 服务不对外网开放，密钥与明文条目名不写本地存储或浏览器缓存。

## 测试

```bash
go test ./...
```

核心单元测试（`crypto_test.go`）必须覆盖：

1. HKDF 校验：确认使用 `hkdf.Expand` 而非 `hkdf.New`（可固定向量或往返自检）。
2. CipherString 往返与验签：随机 64 字节密钥构造 `2.iv|ct|mac`，能正确解密还原；篡改任意 1 字节 MAC 必然返回错误。
3. 级联前缀边界：目标 `"work"` 匹配 `"work"` 与 `"work/sub"`，但**不匹配** `"workshop"`。

## 相关文档

- [vaultwarden-go-minimal-decrypt-spec.md](vaultwarden-go-minimal-decrypt-spec.md)：完整需求与密码学最小实现规范（事实来源）。
- [AGENTS.md](AGENTS.md)：面向贡献者与 AI 编码代理的工程约束、凭据安全红线与验收清单。
