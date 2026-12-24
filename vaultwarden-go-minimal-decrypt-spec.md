# Vaultwarden / Bitwarden 纯 Go 最小解密链路实现方案（Spec）

> **目标**：使用纯 Go（无外部 CLI 依赖）实现单一静态二进制工具，通过 API + `access_token`（配合内存中使用的 `email` + `masterPassword` 派生密钥）拉取 Vaultwarden 数据、解密出文件夹名与条目名，并支持按路径前缀/正则进行**级联匹配与批量软/硬删除**。
>
> **范围裁剪**：仅覆盖个人 `Folder` 与 `Cipher` 名称解密及批量删除，忽略组织密钥、RSA 私钥、附件、TOTP 等非必需逻辑。

---

## 1. 依赖库（Go 1.22+）

仅需 Go 标准库与官方扩展库 `golang.org/x/crypto`：

- 标准库：`crypto/aes`、`crypto/cipher`、`crypto/hmac`、`crypto/sha256`、`encoding/base64`、`encoding/json`、`net/http`、`strings`、`sort`
- 扩展库：
  - `golang.org/x/crypto/pbkdf2`
  - `golang.org/x/crypto/argon2`
  - `golang.org/x/crypto/hkdf`

---

## 2. 数据流与 API 清单

假设 Vaultwarden 服务地址为 `{BASE_URL}`（注意去掉末尾 `/`）：

| 步骤 | HTTP 接口 | 认证方式 | 用途 |
| :--- | :--- | :--- | :--- |
| 1 | `POST {BASE_URL}/identity/accounts/prelogin` | 无 | 获取用户的 `kdf`、`kdfIterations`、`kdfMemory`、`kdfParallelism` |
| 2 | `GET {BASE_URL}/api/sync` | `Authorization: Bearer {access_token}` | 拉取 `profile.key`、`folders[]`、`ciphers[]` |
| 3 | `PUT {BASE_URL}/api/ciphers/delete` | Bearer Token | **软删除（进回收站）**，Body: `{"ids": ["..."]}` |
| 4 | `DELETE {BASE_URL}/api/ciphers` | Bearer Token | **彻底硬删除**，Body: `{"ids": ["..."]}` |
| 5 | `DELETE {BASE_URL}/api/folders/{id}` | Bearer Token | 删除单个文件夹 |

> **关键约束**：Vaultwarden 为零知识端到端加密架构，`access_token` 只能通过 API 鉴权，**无法解密密文**。程序必须额外接收用户的 `email` 和 `masterPassword`（仅在内存中用于派生密钥，禁止落盘或打印日志）。

---

## 3. 密码学最小实现规范

### 步骤 A：派生 `MasterKey`（32 字节）

1. 请求 `POST /identity/accounts/prelogin`，请求体：
   ```json
   { "email": "user@example.com" }
   ```
2. 响应结构体：
   ```go
   type PreloginResp struct {
       Kdf            int `json:"kdf"`            // 0 = PBKDF2-SHA256, 1 = Argon2id
       KdfIterations  int `json:"kdfIterations"`
       KdfMemory      int `json:"kdfMemory"`      // MB（仅 kdf == 1）
       KdfParallelism int `json:"kdfParallelism"` // 仅 kdf == 1
   }
   ```
3. 规范化邮箱盐值：
   ```go
   emailSalt := strings.ToLower(strings.TrimSpace(email))
   ```
4. 计算 `masterKey`（固定 32 字节）：
   - **`kdf == 0`（PBKDF2-SHA256）**：
     ```go
     masterKey = pbkdf2.Key([]byte(password), []byte(emailSalt), resp.KdfIterations, 32, sha256.New)
     ```
   - **`kdf == 1`（Argon2id）**：
     ```go
     salt := sha256.Sum256([]byte(emailSalt))
     masterKey = argon2.IDKey(
         []byte(password),
         salt[:],
         uint32(resp.KdfIterations),
         uint32(resp.KdfMemory*1024), // MiB -> KiB
         uint8(resp.KdfParallelism),
         32,
     )
     ```

### 步骤 B：HKDF-Expand 派生 `StretchedMasterKey`（64 字节）

Bitwarden 使用的是 **HKDF-Expand**（跳过 Extract 阶段，直接将 `masterKey` 作为 PRK）：

- `encKey`（32 字节）：`hkdf.Expand(sha256.New, masterKey, []byte("enc"))`
- `macKey`（32 字节）：`hkdf.Expand(sha256.New, masterKey, []byte("mac"))`

> **踩坑提示**：必须使用 `hkdf.Expand`，**不要**使用 `hkdf.New`（`hkdf.New` 会多做一步 Extract，导致密钥完全不对）。

### 步骤 C：解析与解密 CipherString（核心函数 `DecryptString`）

Vaultwarden 返回的所有密文字符串格式统一为：

```text
{type}.{iv_b64}|{ct_b64}|{mac_b64}
```

最小实现只需支持 **`type == "2"`**（即 `AesCbc256_HmacSha256_B64`，Bitwarden/Vaultwarden 默认加密类型）：

1. 按 `.` 分割出 `typeStr` 和 `payload`（校验 `typeStr == "2"`）。
2. 将 `payload` 按 `|` 分割出 `ivB64`、`ctB64`、`macB64`，并分别用 `base64.StdEncoding.DecodeString` 解码。
3. **HMAC-SHA256 验签（必须执行）**：
   - 计算 `HMAC-SHA256(macKey, append(iv, ct...))`。
   - 使用 `hmac.Equal(computedMAC, mac)` 常量时间比较，不相等直接返回错误（主密码错误或 Key 不匹配会在此处直接拦截）。
4. **AES-256-CBC 解密**：
   - 使用 `encKey` 初始化 `aes.NewCipher`，检查 `len(ct)%aes.BlockSize == 0` 且 `len(iv) == aes.BlockSize`。
   - 使用 `cipher.NewCBCDecrypter(block, iv)` 解密 `ct`。
5. **PKCS#7 去填充**：
   - 校验解密结果非空，读取最后一个字节 `padLen := int(plain[len(plain)-1])`。
   - 校验 `1 <= padLen <= aes.BlockSize` 且 `padLen <= len(plain)`，并确认末尾 `padLen` 个字节全部等于 `padLen`。
   - 返回 `plain[:len(plain)-padLen]`。

### 步骤 D：解密对称密钥 `UserKey`（64 字节）

1. 从 `GET /api/sync` 响应中取出 `profile.key`（type 2 密文字符串）。
2. 使用步骤 B 得到的 `(encKey, macKey)` 调用 `DecryptString(profile.key)`。
3. 得到 **64 字节原始字节**（注意：解密结果是 raw bytes，不是 UTF-8 字符串）：
   - `userEncKey = userKey[:32]`
   - `userMacKey = userKey[32:64]`

### 步骤 E：解密 Folder 与 Cipher 名称

使用 `(userEncKey, userMacKey)` 遍历 `/api/sync` 响应数组：

- `Folders[i].Name` → `DecryptString(folder.Name, userEncKey, userMacKey)` → 得到明文路径，例如 `"工作/项目A/已归档"`。
- `Ciphers[i].Name` → `DecryptString(cipher.Name, userEncKey, userMacKey)` → 得到明文条目名称。

> **说明**：若某个 `Cipher` 属于组织（`organizationId != nil`）且无法用 `userKey` 解密，最小链路可直接跳过解密或仅根据明文 `folderId` 做归属过滤。

---

## 4. `/api/sync` 最小 JSON 结构映射

```go
type SyncResp struct {
    Profile struct {
        Key string `json:"key"`
    } `json:"profile"`
    Folders []struct {
        ID   string `json:"id"`
        Name string `json:"name"` // 密文
    } `json:"folders"`
    Ciphers []struct {
        ID             string  `json:"id"`
        FolderID       *string `json:"folderId"`
        OrganizationID *string `json:"organizationId"`
        Name           string  `json:"name"`        // 密文
        DeletedDate    *string `json:"deletedDate"` // 非 nil 表示已在回收站
    } `json:"ciphers"`
}
```

---

## 5. 级联匹配与批量删除逻辑

1. **文件夹级联规则**：
   - Vaultwarden 中不存在外键父子关系，文件夹层级完全由 `/` 分隔。
   - 匹配目标文件夹 `target` 时，级联子文件夹的判定条件**必须**为：
     ```go
     folderName == target || strings.HasPrefix(folderName, target+"/")
     ```
   - 禁止省略 `+ "/"`，避免目标 `"工作"` 误匹配 `"工作室"`。

2. **批量删除分片与顺序**：
   - `PUT /api/ciphers/delete` 或 `DELETE /api/ciphers` 建议每批最多传递 **500 个 ID**。
   - 执行顺序：**先删 Ciphers，再删 Folders**。
   - 删除 Folder 时，按路径深度（`/` 的数量）**从深到浅**降序排序，逐个调用 `DELETE /api/folders/{id}`。

3. **默认安全防呆**：
   - 默认开启 `--dry-run`，仅打印即将删除的文件夹列表、条目总数及条目明文名称，不发起写请求。
   - 仅当显式传入 `--confirm` 或用户在终端输入 `YES` 时，才执行删除操作。
   - 默认过滤掉 `DeletedDate != nil` 的条目（除非显式指定包含/清理回收站）。

---

## 6. 单元测试自检清单（`crypto_test.go`）

1. **HKDF 校验**：确认调用的是 `hkdf.Expand` 而非 `hkdf.New`。
2. **CipherString 往返与验签**：随机生成 64 字节密钥，按 AES-256-CBC + PKCS#7 + HMAC-SHA256 构造 `2.iv|ct|mac`，验证 `DecryptString` 能正确还原原文，且篡改任意 1 字节 MAC 必然报错。
3. **级联前缀边界测试**：验证目标 `"work"` 匹配 `"work"` 和 `"work/sub"`，但**不匹配** `"workshop"`。

---

## 7. 配套 WebUI 规范

> **目标**：除命令行外，提供一个内置的简单 WebUI。用户在浏览器中即可完成“检查凭据就绪状态 -> 输入匹配条件并预览（Dry-Run）-> 输入 `YES` 确认并执行软/硬删除”的完整流程。WebUI 与 CLI 必须复用同一套核心解密、匹配与删除代码。

### 7.1 形态与依赖约束

- **纯内嵌静态页面**：后端使用标准库 `net/http`，前端 HTML/CSS/JS 通过 `//go:embed` 打包进同一个静态二进制（或作为字符串常量内嵌）。
- **零前端构建链 / 零外部 CDN**：使用原生 HTML + CSS + Vanilla JavaScript；禁止使用需要 Node/npm 构建的框架，禁止从公网 CDN 加载脚本或样式。
- **不引入第三方 Web 框架**：仅使用标准库 `net/http` 实现本地路由与 Handler。

### 7.2 启动与本地访问安全

- 启动方式：CLI 传入 `--web`（或 `serve` 子命令）启动 WebUI 服务，默认监听 **`127.0.0.1:0`**（仅本机回环、自动分配空闲端口）；如指定端口或地址，非回环地址必须显式确认并给出安全告警。
- **会话令牌鉴权**：启动时生成 32 字节密码学随机令牌（hex/base64url）。启动后在终端打印形如 `http://127.0.0.1:<port>/#token=<random>` 的访问 URL。
  - 前端从 URL **fragment**（`location.hash`）读取 token 后立即用 `history.replaceState` 清除地址栏 hash，防止留存与泄露；token 仅保存在页面内存变量中。
  - 所有 `/api/web/*` 请求由前端通过自定义请求头 `X-VW-Token` 携带 token；后端用 `subtle.ConstantTimeCompare` 校验，失败返回 `401`。
  - 禁止把 token 放在 URL query 参数中（避免进入访问日志与浏览器历史）。
- **防跨站与响应头**：写接口校验 `Origin`（非空时必须与当前 Host 同源）；所有响应设置 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`。

### 7.3 WebUI 本地 HTTP 接口（仅供页面调用）

| 接口 | 方法 | 说明 |
| :--- | :--- | :--- |
| `/`（及静态资源） | GET | 返回内嵌页面与静态资源，不要求 token |
| `/api/web/status` | GET | 返回非敏感配置状态：`host`、`.env` 是否就绪、Windows 凭据是否已找到、`email` 脱敏提示（如 `a***@domain`）；**绝不返回密码、client_secret 或完整 token** |
| `/api/web/preview` | POST | 执行只读同步与解密匹配（Dry-Run）。Body: `{ "target": "...", "mode": "prefix" \| "regex", "includeDeleted": false }`。返回 `previewId`、匹配文件夹列表（ID/明文路径/深度）、匹配条目数、条目明细（条目 ID/明文名称/所属文件夹路径）、组织跳过计数，并缓存删除计划 |
| `/api/web/execute` | POST | 执行删除。Body: `{ "previewId": "...", "confirmText": "YES", "hard": false }`。后端强制校验会话 token、`confirmText == "YES"`、`previewId` 存在且未过期/未使用 |

**预览票据（Preview Ticket）约束：**

- 服务端在内存中保存 `previewId -> 删除计划（Cipher IDs、Folder IDs 及深度顺序、hard 标志、过期时间）`，有效期建议 5 分钟，**一次性使用**：执行后（无论成败）立即删除，防止重放。
- 默认返回的预览只对应预览时确定的 `includeDeleted` 集合；`execute` 阶段不得绕过预览直接删除全库或接受前端任意拼装的超大 ID 集合（仅接受有效 `previewId` 对应的已缓存计划；若需修改软/硬删除类型，重新预览或仅允许在预览选项范围内切换，推荐直接重新预览）。
- 执行顺序仍严格遵循第 5 节：Cipher 分批（每批 ≤ 500）软删或硬删 -> Folder 按路径深度从深到浅逐个删除。任一上游请求失败即中止后续写操作并返回已完成计数。

### 7.4 页面交互流程（简单三步）

1. **状态确认**：页面加载自动调用 `/api/web/status`。显示服务地址与凭据就绪状态（优先自动使用 `.env` + Windows 凭据，用户无需手填密码；若提供手动覆盖输入，邮箱/主密码输入框使用 `type="password"` 且绝不回填已保存的密码）。
2. **条件输入与预览**：输入文件夹路径前缀（或切换正则模式）、选择是否包含回收站条目（默认不含）、软删除或硬删除（默认软删除，硬删除需额外勾选风险确认）。点击“预览（Dry-Run）”调用 `/api/web/preview`。
3. **确认与执行**：页面清晰列出匹配文件夹列表、条目总数与条目名称；用户必须手动在确认框输入精确大写 `YES`，并点击“执行删除”，前端才发送 `/api/web/execute`。执行期间禁用重复提交按钮，完成后展示成功/失败统计。

### 7.5 WebUI 特有的机密与 XSS 红线

- **机密不出服务端内存**：`masterPassword`、`client_secret`、`access_token`、`profile.key`、派生密钥、原始密文**一律不得下发到前端**，也不得出现在前端报错信息中。
- **前端禁止持久化敏感数据**：禁止写入 `localStorage`、`sessionStorage`、普通 Cookie；后端日志禁止记录 `/api/web/*` 请求体、请求头中的 token 与密码字段。
- **严防 DOM XSS**：解密出的文件夹名与条目名属于不可信明文（可能包含 `<img onerror=...>` 等恶意字符串）。前端渲染时必须使用 `textContent` / `document.createTextNode`，**严禁使用 `innerHTML` 拼接未转义的名称**；后端 JSON 编码使用标准库 `encoding/json`。
- WebUI 关闭或进程退出时清空内存中的预览缓存与派生密钥切片（`clear()`）。

### 7.6 WebUI 测试要求

使用标准库 `net/http/httptest` 对 Handler 进行测试（上游 Vaultwarden 也用 `httptest.NewServer` 模拟）：

1. 无有效 `X-VW-Token` 请求 `/api/web/*` 返回 `401`；跨源 `Origin` 的写请求被拒绝。
2. `/api/web/preview` 只调用上游只读接口（上游写接口调用计数为 0），返回正确的 `previewId` 与匹配列表，且响应 JSON 不包含密码、`client_secret`、`access_token` 或密钥材料。
3. `/api/web/execute` 在 `confirmText != "YES"`、`previewId` 不存在/过期/重复使用时必须拒绝，且上游写接口调用计数保持为 0；合法请求按第 5 节顺序与批次上限调用上游，执行后该 `previewId` 立即失效。

---

## 8. 实测补充规范：现代 V2 加密、OAuth 兼容与 CI 流程

> 本节记录针对真实新版 Vaultwarden 实例实测后确认并实现的补充规范。与第 1–5 节存在格式差异时，以本节对 V1/V2 并存的说明为准。

### 8.1 OAuth Token 接口与请求头兼容

1. `POST /identity/connect/token`（`grant_type=client_credentials`）的表单除 `grant_type`、`scope`、`client_id`、`client_secret` 外，**必须携带 snake_case 字段** `device_identifier`（UUIDv4）、`device_name`、`device_type`（`8`）。仅放 HTTP 自定义头会被服务端以 `device_identifier cannot be blank` 拒绝。
2. **所有 API 请求**（token、prelogin、sync、写操作）必须携带请求头 `Bitwarden-Client-Version`（默认常量 `"2026.12.0"`）。服务端会拒绝过低版本（`invalid_client_version`）。
3. Token 接口存在 HTTP 429 限流：客户端必须缓存 token（按 `expires_in` 提前 60s 过期）并跨请求复用 `http.Client`/token，不得每次预览或删除都重新取 token。
4. `/api/sync` 中 `profile.key` 为空时回退 `profile.masterKeyEncryptedUserKey`。

### 8.2 两代用户密钥与密文格式

1. **V1（Legacy）**：`profile.key`（Type 2，用 stretched master key 解密）得到 64 字节 `UserKey`（`[:32]` enc、`[32:]` mac）；文件夹与条目名为 `2.iv|ct|mac`。
2. **V2 UserKey（COSE `CoseKey`）**：`profile.key` 解密后为 CBOR `CoseKey` map（约 68B），尾部常附 PKCS#7 类填充字节使总长 >64B。标签：`1`=`kty`(4=Symmetric)、`2`=`kid`、`3`=`alg`、`-1`=对称密钥 `k`（32B）。支持的 `alg`：
   - `3`：IANA `A256GCM`（注意不是 `1`）；
   - `-70000`：`XChaCha20-Poly1305`；
   - `-70010`：`XAES-256-GCM`（C2SP 规范：CMAC 派生 32B 子密钥 `Kx`，取原 24B nonce 的后 12B 作为 GCM nonce，原 nonce 前 12B 进入 KDF Context `N[:12]`）。
3. **Type 7 密文**：格式 `7.{base64(CBOR COSE_Encrypt0)}`（单段，无 `|`）。CBOR 结构为 `[protected_bstr, unprotected_map, ciphertext_bstr]`：
   - AAD 为 RFC 9052 `Enc_structure`：`["Encrypt0", bstr(protected_map_bytes), bstr(external_aad="")]` 的标准 CBOR 编码。
   - nonce（`iv`）在 unprotected map 标签 `5`（兼容 protected 标签 `5`）；protected 中 `alg`（标签 `1`）必须与 key 算法一致，`kid`（标签 `4`）若存在必须与 key `kid` 一致。
   - protected `content_type`（标签 `3`）为 `"application/x.bitwarden.utf8-padded"` 时，明文末尾为自长度填充，去填充后须校验填充字节全部相等。
4. **V2 条目 `SealedCipherBlob`**：此类条目 `cipher.name == ""`，真实数据在 `cipher.key`（条目密钥，`UserKey` 加密的 Type 7 或 Type 2 密文）与 `cipher.data`（JSON 字符串 `{"format_version":1,"wrapped_cek":"...","envelope":"..."}`）：
   - `UserKey` 解 `cipher.key` 得到 64B 条目 AES-CBC-HMAC 密钥；
   - 用该条目密钥解 `wrapped_cek` 得到 CEK 的 CBOR `CoseKey`（通常 `alg=3` A256GCM，可带尾部填充）；
   - 用 CEK 解 `"7." + envelope`（`envelope` 为不带 `"7."` 前缀的 COSE base64 串，content_type 通常为 `cbor-padded`）；
   - 解析明文中 CBOR map 的 `"name"` 字段（兼容 `"content"` 子 map 中的 `"name"`；解析首个 CBOR 值后忽略尾部填充字节）。

### 8.3 不可读条目永不删除原则

- 凡名称无法解密、缺失密钥/信封字段、认证失败或 CBOR 结构异常的条目，一律标记 `NameDecrypted = false` 并排除在 `DeletePlan` 之外。
- 属于组织（`organizationId != nil`）的计入 `skippedOrgCount`；其余不可读个人条目计入 `skippedUnreadableCount`。CLI 与 WebUI 预览均向用户展示跳过计数。

### 8.4 CI 与分支合并规范

- CI 工作流 `.github/workflows/ci.yml` 包含 `build-and-test`（Ubuntu Go 1.22 / Ubuntu stable / Windows stable，含 `gofmt`、`go mod tidy` diff 检查、`go vet`、`-race` 测试与 `CGO_ENABLED=0` 构建）、`cross-build`（linux/amd64、windows/amd64、windows/arm64、darwin/arm64）以及聚合检查 `ci-passed`。
- **严禁直接向 `main` push/commit**。所有变更必须走：功能分支开发 -> push 功能分支 -> 创建 PR（`base: main`） -> **CI 全部通过（`ci-passed` 成功）后 merge 进 `main`**。

### 8.5 图标、桌面静默启动与 WebUI 关闭服务

1. **图标资源**：`assets/vw-prune.ico`（含 16–256 多尺寸）、`assets/vw-prune.png` 由 `scripts/generate_icon.py`（仅开发期 Pillow 绘图，运行时零依赖）生成；WebUI 内嵌字节一致的 `internal/webui/static/favicon.ico` 并在 `/favicon.ico` 提供（无需 token），页面头部展示小图标。
2. **Windows 桌面快捷方式与后台静默运行**：
   - 根目录 `Create-DesktopShortcut.ps1` 使用 `go build -trimpath -ldflags="-s -w -H windowsgui"` 构建 `dist/vw-prune.exe`（Windows GUI 子系统，双击无控制台窗口），并用 `WScript.Shell` 在桌面（`[Environment]::GetFolderPath('Desktop')`）创建 `vw-prune WebUI.lnk`：`TargetPath = dist\vw-prune.exe`，`Arguments = --web --open-browser`，`WorkingDirectory = <仓库根目录>`，`IconLocation = assets\vw-prune.ico,0`。
   - 因 Windows 默认双击 `.ps1` 打开记事本，另附纯 ASCII 的 `Create-DesktopShortcut.cmd`（UTF-8 BOM 的 `.ps1` 则兼容中文系统 PowerShell 5.1），供用户直接双击生成快捷方式。
   - `--open-browser`（仅允许与 `--web` 搭配）在监听端口就绪后通过 Win32 `ShellExecuteW`（verb=`open`）直接调起默认浏览器打开完整 `http://127.0.0.1:<port>/#token=...` URL，令牌仅由内存传递给浏览器，不落盘、不经过 `cmd`/`powershell` 中转。
3. **WebUI 关闭服务按钮**：页面右上角提供「关闭服务」按钮，执行删除中禁用。点击并浏览器确认后调用 `POST /api/web/shutdown`（需有效 `X-VW-Token` 且同源 `Origin` 校验通过）。后端立即标记 `shuttingDown`、清空全部预览票据并拒绝后续业务请求（503），先返回 200 再在后台延迟触发 `ShutdownFunc`（清空会话密码与密钥内存、优雅关闭 HTTP Server 退出进程）。关闭后页面隐藏操作区并清空已展示的明文列表（含文件夹目录面板）。

### 8.6 文件夹目录浏览（免除回源客户端查路径）

- 共享汇总逻辑 `vault.BuildFolderCatalog(dv)`：返回排序后的文件夹列表（`id`/`name`/`depth`/`cipherCount`）与汇总计数；`cipherCount` 为该文件夹直属的可读非回收站条目数（**不含子文件夹**），垃圾回收站条目、不可读个人条目与组织条目分别汇总到 `trashFilteredCount`、`skippedUnreadableCount`、`skippedOrgCount`。
- CLI `--list-folders`：只读打印上述目录与计数，不执行删除（禁止与 `--target`/`--regex`/`--confirm` 混用），上游写请求数必须为 0。
- WebUI `POST /api/web/folders`（经 `guard` 校验 token、Origin、POST 方法）与页面文件夹浏览面板：页面凭据就绪后自动加载目录，支持关键字过滤；「填入」仅设置目标输入框，`「预览」`仅触发既有 Dry-Run `/api/web/preview` 流程（级联匹配且只读），绝不直接触发执行删除。目录渲染全部使用 `textContent` 防 DOM XSS，服务关闭时清空目录数据与 DOM 节点。
