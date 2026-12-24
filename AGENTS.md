# AGENTS.md

本文件面向在本仓库中工作的开发者与 AI 编码代理。实现任何代码前，请先阅读 `vaultwarden-go-minimal-decrypt-spec.md`（需求与密码学事实来源）。

## 1. 项目目标与范围

- **目标**：纯 Go、单一静态二进制工具 `vw-prune`，不依赖任何外部 CLI（禁止调用 `bw`、`openssl`、`curl` 等外部进程）。同时支持 **CLI 与内嵌 WebUI** 两种操作入口。
- **功能**：获取 `access_token` -> 拉取 Vaultwarden 数据 -> 本地解密个人文件夹名与条目名 -> 按路径前缀/正则级联匹配 -> 批量软删除（进回收站）或硬删除。用户既能在终端用参数完成，也能在 WebUI 页面中完成预览与确认删除。
- **非目标（不要实现）**：组织密钥体系 / RSA 私钥、附件、TOTP、完整客户端同步协议；**不要做复杂的 SPA 前端框架或后台常驻多用户服务**。组织 Cipher（`organizationId != nil`）无法用个人 `UserKey` 解密名称时，计入 `skippedOrgCount` 并跳过删除。
- **当前阶段**：核心 Go 代码、CLI、内嵌 WebUI、V1/V2 加解密适配与 GitHub Actions CI **均已实现**。本分支新增 WebUI 登录认证（默认密码 `admin` 强制改密）、SQLite 加密机密存储、可选 Windows 凭据写入（`CredWriteW` + TargetName）与删除二级密码确认；后续修改请保持既有安全边界与测试覆盖。

## 2. 依赖与技术红线

- **Go 版本**：1.22+（`go.mod` 声明 `go 1.22` 或更高兼容版本）。
- **允许的依赖**：
  - 标准库（如 `crypto/aes`、`crypto/cipher`、`crypto/hmac`、`crypto/sha256`、`crypto/rand`、`crypto/subtle`、`embed`、`encoding/base64`、`encoding/hex`、`encoding/json`、`encoding/binary`、`net/http`、`net/url`、`strings`、`sort`、`regexp`、`syscall`、`unsafe` 等）。
  - 仅 `golang.org/x/crypto` 下的 `pbkdf2`、`argon2`、`hkdf`、`chacha20poly1305`（以及间接引入的 `golang.org/x/sys` 传递依赖）。
  - **纯 Go SQLite 驱动 `modernc.org/sqlite`**（锁定 v1.34.x 以兼容 Go 1.22；禁止引入需要 CGO 的 `mattn/go-sqlite3`，必须保持 `CGO_ENABLED=0` 可编译与跨平台交叉编译）。
- **WebUI 也不引外部框架与前端依赖**：只用标准库 `net/http` + `//go:embed`；前端只用原生 HTML/CSS/Vanilla JS，禁止 Gin/Echo/Fiber 等第三方 Web 框架，禁止 Node/npm 构建链，禁止引用公网 CDN 脚本/样式。
- **不要**为读写 Windows 凭据引入 `go-keyring`、WMI 封装库或 PowerShell 子进程。使用标准库 `syscall.NewLazyDLL("advapi32.dll")` 调用 `CredReadW`、`CredWriteW` 与 `CredFree`（CRED_TYPE_GENERIC = 1），`CredReadW` 返回的指针用完必须调用 `CredFree`。
- Windows 上 `cmdkey` / `CredWriteW` 写入的通用凭据 `CredentialBlob` 是 **UTF-16LE** 字节（可能带末尾 `\x00\x00`）：读取后去除末尾 NUL，按 UTF-16LE 解码为字符串；若长度为奇数或解码异常可回退 UTF-8 处理。`UserName` 即 `email`，Blob 解码结果即 `masterPassword`。`CredWriteW` 写入时使用 `Persist=CRED_PERSIST_LOCAL_MACHINE(2)`、UTF-16LE 编码且不超过 2560 字节。

## 3. 密码学实现要点与踩坑防范

### 3.1 MasterKey（32 字节）

- 邮箱盐：`emailSalt := strings.ToLower(strings.TrimSpace(email))`（**用于 KDF 盐**；OAuth/prelogin 的 email 也保持 trim 后一致）。
- `PreloginResp` 字段：`kdf`（0 = PBKDF2-SHA256，1 = Argon2id，其他值报错）、`kdfIterations`、`kdfMemory`（MB）、`kdfParallelism`。
- `kdf == 0`：`pbkdf2.Key([]byte(password), []byte(emailSalt), resp.KdfIterations, 32, sha256.New)`。
- `kdf == 1`：盐为 `sha256.Sum256([]byte(emailSalt))`；`argon2.IDKey([]byte(password), salt[:], uint32(resp.KdfIterations), uint32(resp.KdfMemory*1024), uint8(resp.KdfParallelism), 32)`。**注意 `kdfMemory` 必须乘 1024 转为 KiB**，且 Argon2id 的盐是邮箱 SHA-256 而非原始邮箱字符串。

### 3.2 StretchedMasterKey（HKDF-Expand，禁止用 hkdf.New）

- 必须跳过 Extract，直接用 `hkdf.Expand(sha256.New, masterKey, info)`（`info` 分别为 `[]byte("enc")` 和 `[]byte("mac")`）。
- **API 签名注意**：`golang.org/x/crypto/hkdf.Expand` 返回的是 `io.Reader`，不是 `[]byte`！必须用 `io.ReadFull(r, buf)` 各读取 32 字节到 `encKey` 与 `macKey`：

  ```go
  encKey := make([]byte, 32)
  if _, err := io.ReadFull(hkdf.Expand(sha256.New, masterKey, []byte("enc")), encKey); err != nil {
      return err
  }
  ```

### 3.3 `DecryptString`（建议签名返回 `([]byte, error)`）

CipherString 格式：`{type}.{iv_b64}|{ct_b64}|{mac_b64}`，最小实现只支持 `type == "2"`。

1. 按第一个 `.` 分割，校验 `typeStr == "2"`。
2. 将剩余部分按 `|` 分割为 3 段并分别用 `base64.StdEncoding.DecodeString` 解码为 `iv`、`ct`、`mac`。
3. **先验签再解密**：计算 `HMAC-SHA256(macKey, iv || ct)`，用 `hmac.Equal(computedMAC, mac)` 常量时间比较，不等直接返回错误（错误信息中不要包含密钥或密文原文）。
   - **Go slice 陷阱**：不要直接 `append(iv, ct...)`（若 `iv` 底层数组有剩余容量会改写原数据），应使用 `h := hmac.New(sha256.New, macKey); h.Write(iv); h.Write(ct)` 或预分配新切片。
4. AES-256-CBC 解密：校验 `len(iv) == aes.BlockSize` 且 `len(ct) > 0 && len(ct)%aes.BlockSize == 0`，使用 `cipher.NewCBCDecrypter(block, iv)`。
5. 严格 PKCS#7 去填充：校验非空，`padLen := int(plain[len(plain)-1])`，要求 `1 <= padLen && padLen <= aes.BlockSize && padLen <= len(plain)`，且末尾 `padLen` 个字节全部等于 `byte(padLen)`。
6. 返回值语义：`profile.key` 解密结果是 **64 字节 raw bytes**（非 UTF-8 字符串），所以 `DecryptString` 返回 `[]byte` 最通用；解密文件夹/条目名时再由调用方转 `string`。

### 3.4 UserKey 与名称解密（V1 与 V2 双格式）

- 用 `(encKey, macKey)`（或 OAuth token + 主密码派生的 stretched key）解密 `profile.key` 得到原始字节 `userKeyRaw`，统一交给 `ParseUserKeyMaterial(userKeyRaw)` 解析为 `*KeyMaterial`：
  - **V1（`KeyKindLegacy`）**：`len(userKeyRaw) == 64`，`userKey[:32]` 为 AES encKey，`userKey[32:64]` 为 HMAC macKey。
  - **V2（`KeyKindCOSE`）**：`userKeyRaw` 为 CBOR `CoseKey` map（外层常带尾部 PKCS#7 类填充字节使总长 >64B；解析前识别并剥离合法尾部填充，或直接从偏移 0 解析首个 CBOR map）。COSE map 标签：`1` = `kty`（对称密钥为 `4`）、`2` = `kid`（可选 `[]byte`）、`3` = `alg`（算法编号，**注意 IANA `A256GCM = 3`**，不是 `1`）、`-1` = 对称密钥 `k`（32 字节）。支持算法：`XAES-256-GCM (-70010)`、`XChaCha20-Poly1305 (-70000)`、`A256GCM (3)`。
- 名称/密文统一用 `DecryptWithKey(cipherStr, keyMaterial)` 解密，按前缀分发：
  - **Type 2（`2.iv|ct|mac`）**：仅允许 `KeyKindLegacy`，先 `hmac.Equal` 验签再 AES-CBC + 严格 PKCS#7 去填充。
  - **Type 7（`7.<base64 COSE_Encrypt0 CBOR>`，单段无 `|`）**：仅允许 `KeyKindCOSE`。CBOR 为 3 元数组 `[protected_bstr, unprotected_map, ciphertext_bstr]`：
    - `protected`（标签 `1`=alg、`3`=content_type、`4`=kid）必须与 key 的 `Alg`/`KeyID` 一致（若 header 携带）。
    - `nonce`（iv）在 unprotected map 标签 `5`（回退 protected 标签 `5`）。
    - **AAD 必须是 RFC 9052 Enc_structure**：`0x83 || cborText("Encrypt0") || cborBytes(protectedBytes) || 0x40`，**不要直接拿 `protBytes` 裸做 AAD**。
    - `XAES-256-GCM` 实现遵循 C2SP 规范：CMAC 子密钥 `K1`（左移 1 位、MSB 进位时异或 `0x87`），`M1 = 0x00||0x01||0x58||0x00||N[:12]`、`M2 = 0x00||0x02||0x58||0x00||N[:12]`，`Kx = AES_K(M1^K1)||AES_K(M2^K1)`，子 nonce 为 `N[12:]`（12B），再走 AES-256-GCM。
    - 若 protected `content_type == "application/x.bitwarden.utf8-padded"`，去填充后再返回 UTF-8 文本。
  - **V2 `SealedCipherBlob`（`ciphers[].name == ""` 且带 `key`/`data`）**：此类条目的名称不在 `name` 字段中！解包链：`UserKey` 解密 `cipher.key` 得 64B 条目 legacy 密钥 -> 用它解密 `data` JSON 中的 `wrapped_cek` 得 CEK 的 CBOR `CoseKey`（通常 `alg=3` A256GCM）-> 用 CEK 解密 `"7." + envelope`（`envelope` 字段本身是不带 `"7."` 前缀的 base64 COSE 字节）-> 解析 CBOR map 的 `"name"`（兼容嵌套在 `"content"` map 内）。
- **不可读条目保护（红线）**：单个 Cipher 名称解密失败时标记 `NameDecrypted = false`，**绝不写入 `DeletePlan`**（组织条目计入 `skippedOrgCount`，其余计入 `skippedUnreadableCount`）；文件夹名称解密失败仍应报错以便用户排查。

### 3.5 OAuth 与 HTTP 兼容要求（真实 Vaultwarden 实测）

- `POST /identity/connect/token` 的 `application/x-www-form-urlencoded` 表单必须包含 **snake_case** 的 `device_identifier`、`device_name`、`device_type`（`device_identifier` 用 UUIDv4），只放 HTTP 头会报 `device_identifier cannot be blank`。
- 所有 HTTP 请求必须携带 `Bitwarden-Client-Version` 请求头（当前常量 `DefaultClientVersion = "2026.12.0"`），过旧版本会被服务端 `invalid_client_version` 拒绝。
- token 接口有 HTTP 429 限流：使用 `Client.EnsureToken` 复用缓存 token（`expires_in` 减 60s 余量），`vaultSession` 复用同一个 `Client` 实例。

## 4. `/api/sync` 最小结构

```go
type SyncCipher struct {
    ID             string  `json:"id"`
    FolderID       *string `json:"folderId"`
    OrganizationID *string `json:"organizationId"`
    Name           string  `json:"name"`
    Key            *string `json:"key"`  // V2 SealedCipherBlob 条目密钥
    Data           *string `json:"data"` // V2 SealedCipherBlob JSON（wrapped_cek / envelope）
    DeletedDate    *string `json:"deletedDate"`
}
```

注意 JSON tag 全部为小写 camelCase（`name`、`folderId`、`organizationId`、`deletedDate`、`key`、`data`）。

## 5. 匹配、删除顺序与安全防呆

1. **级联前缀判定**（必须带斜杠）：
   ```go
   folderName == target || strings.HasPrefix(folderName, target+"/")
   ```
   严禁只写 `strings.HasPrefix(folderName, target)`（会把 `"工作室"` 匹配进 `"工作"`）。若目标末尾带 `/`，先 `strings.TrimRight(target, "/")` 规范化（根目录特殊场景单独处理，不要空字符串误匹配全部）。
2. **正则模式**：对用户传入的正则做 `regexp.Compile`，编译失败直接退出，不要静默降级。
3. **默认跳过回收站**：默认过滤 `DeletedDate != nil` 的条目；只有显式开启包含回收站参数才纳入。
4. **分批与顺序**：
   - `PUT /api/ciphers/delete`（软删除）或 `DELETE /api/ciphers`（硬删除），Body 均为 `{"ids": [...]}`，每批最多 **500** 个 ID。
   - 顺序：**先删 Ciphers，再删 Folders**。
   - 删除 Folder：`DELETE /api/folders/{id}` 逐个调用；排序按路径中 `/` 数量**从深到浅**降序（深度相同可再按名称排序保证确定性）。
5. **Dry-Run 与确认**：
   - 默认 Dry-Run：只打印将删除的文件夹列表、条目总数与条目明文名称，**绝不发起写请求**。
   - 真实执行条件：显式 `--confirm`，或终端交互输入精确字符串 `YES`（不接受 `y`/`yes`/回车）。
   - 写请求需检查 HTTP 状态码与响应体，任一失败立即停止后续批次并报告已完成的批次数量，避免静默部分失败。

## 6. WebUI 设计与安全约束

详细规范见 `vaultwarden-go-minimal-decrypt-spec.md` 第 7 节。实现时重点遵守：

### 6.1 代码组织与内嵌资源

- 核心解密/API/匹配/删除逻辑放在独立内部包（建议 `internal/vault`），**CLI 与 WebUI 共用**，Web handler 里不得复制粘贴另一份删除逻辑。
- WebUI 放在 `internal/webui`，静态资源（`index.html`、`app.js`、`style.css`）用 `//go:embed` 内嵌；`go build` 单步即可产出包含 WebUI 的完整二进制。

### 6.2 监听、鉴权与 HTTP 安全

- 默认监听 `127.0.0.1:0`（仅本机回环、随机端口）。若用户显式绑定非回环地址，必须在启动日志给出醒目安全警告（启动日志本身禁止包含完整 token，token 只在访问 URL 中输出一次给本机用户）。
- 会话 token：启动时用 `crypto/rand` 生成 32 字节随机数（hex 或 base64.RawURLEncoding），通过终端输出的 URL fragment（`#token=...`）交给浏览器。前端读取后立即 `history.replaceState(null, '', location.pathname)` 抹掉地址栏 hash，token 只存 JS 内存变量。
- 所有 `/api/web/*` 接口（除 `/` 静态页外）强制校验请求头 `X-VW-Token`：用 `subtle.ConstantTimeCompare([]byte(got), []byte(want))` 比较，失败返回 `401`。
- 非 GET 请求校验 `Origin` 头：非空时其 scheme+host 必须与请求 `r.Host` 同源，防恶意网页跨站触发本地服务（CSRF）。
- 所有响应统一设置：`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`。
- **禁止在 query string 中传 token**，自定义 `http.Server` 的 `ErrorLog` 与访问日志不得打印请求头或请求体。

### 6.3 本地 API 与一次性预览票据

- `GET /api/web/status`：只返回非敏感状态（`host`、`.env` 是否可读、`target_name` 对应凭据是否存在、脱敏邮箱如 `a***@domain`）。**绝不返回密码、client_secret、access_token**。默认后端按需从 `.env` + Windows 凭据管理器在服务端内存加载凭据，页面无需用户重复输入密码。
- `POST /api/web/folders`（可选，`Dependencies.FoldersFunc` 非空时启用）：只读拉取当前解密视图并调用 `vault.BuildFolderCatalog(dv)` 返回文件夹路径列表与本级直接条目数（不含回收站与不可读条目计数，另附汇总计数）。**绝不发起任何上游写请求**；受 `X-VW-Token` 与 `Origin` 保护，服务关闭中返回 `503`。
- `POST /api/web/preview`：Body 为 `{target, mode, includeDeleted}`（`mode` 为 `"prefix"` 或 `"regex"`）。在服务端内存完成取 token、prelogin、sync、解密与匹配，返回 `previewId`、匹配文件夹（id/明文名/深度）、匹配条目数、条目明细（id/名称/所属文件夹路径）、跳过的组织条目数。**预览绝不调用任何写接口。**
- 删除计划缓存（仅内存，带互斥锁保护）：`map[string]*Plan`，`Plan` 记录 Cipher ID 列表、按深度降序排好的 Folder ID 列表、`includeDeleted` 元信息、创建时间与过期时间（5 分钟 TTL）。
- `POST /api/web/execute`：Body 为 `{previewId, confirmText, hard}`。必须**同时**满足：
  1. 会话 token 有效；
  2. `confirmText == "YES"`（精确大写，服务端硬校验，不信任前端按钮状态）；
  3. `previewId` 在缓存中存在且未过期；取出计划后**立即从缓存删除**（一次性防重放，无论执行成功失败都作废）。
- `POST /api/web/shutdown`（`guard` 中间件保护，校验 `X-VW-Token`、Origin、POST 方法）：
  - 仅当配置了 `Dependencies.ShutdownFunc` 时可用，否则返回 `503`。
  - 调用后先在互斥锁下设置 `shuttingDown = true` 并**立即清空 `s.plans` 中所有缓存删除计划**，随后返回 `200 {"status":"shutting_down"}`，再在独立 goroutine 延迟约 150ms 执行 `ShutdownFunc`（确保响应已刷给浏览器再关监听器）；重复调用幂等（回调只执行一次）。
  - 一旦进入 `shuttingDown` 状态，`status`/`preview`/`execute` 一律返回 `503`，防止关闭途中又发起删除。
  - `main.go` 中的 `ShutdownFunc` 实现：`session.close()`（立即清理内存密码与解密视图）+ `cancelSrv()`（触发 `httpSrv.Shutdown` 优雅停机）。
- 前端「关闭服务」按钮：正在执行删除（`executing == true`）时必须禁用，避免中断上游批次写入；关闭成功后切换显示 `#closed-card` 隐藏 `#app-body`，并清空页面 DOM 中的明文列表与输入框。
- 删除执行严格按规范顺序：Cipher 每批 ≤ 500（`hard` 决定走软删还是硬删接口）-> Folder 按深度降序逐个删除。上游报错立即中止后续批次，返回已完成计数与脱敏错误描述（错误串经检查不含 token/密码）。若 `previewId` 无效或过期，返回 `400` 提示重新预览，**绝不回退为按条件临时重算后直接删除**（防止用户没看到最新匹配结果就误删）。

### 6.4 前端 XSS 与数据持久化红线

- 解密出的文件夹名/条目名是**不可信字符串**：前端插入 DOM 一律用 `textContent` 或 `document.createTextNode`，**严禁用 `innerHTML` 拼接**；表格/列表用 DOM API 构建节点。
- 禁止把 token、密码、条目名称写入 `localStorage` / `sessionStorage` / Cookie / URL 参数。
- 若前端提供手动输入邮箱/主密码覆盖能力：使用 `<input type="password" autocomplete="off">`，提交后清空输入框，且后端**永不**在响应中回传密码字段。

### 6.5 WebUI 登录、强制改密、机密填写与二级密码（本分支形态）

- **双层令牌**：`X-VW-Token`（启动时 URL fragment 传递的本机会话令牌，所有 `/api/web/*` 必须校验）+ 登录后的 `X-Auth-Token`（仅存前端 JS 闭包内存，禁止写入 Cookie/localStorage/sessionStorage/URL）。仅 `/api/web/login` 与 `/api/web/auth/state` 不要求 `X-Auth-Token`；`/api/web/auth/password` 与 `/api/web/auth/logout` 允许 `mustChange` 会话调用；`/api/web/shutdown` 允许已登录的 `mustChange` 会话调用；其余接口在 `mustChange=true` 时一律返回 `403 {"code":"must_change_password"}`。
- **默认密码 `admin` 与强制改密**：`internal/store` 首次打开 SQLite 时写入 `admin` 的 PBKDF2-SHA256（600000 次迭代、16B 随机盐）哈希并置 `must_change_password=1`。即使该标记被清除，只要登录密码等于 `admin`，`VerifyLoginPassword` 仍强制返回 `mustChange=true` 并重新置位。改密要求新密码 ≥ 8 字符、不能为 `admin`、不能与旧密码相同；改密成功后保留当前会话并撤销其他全部会话。
- **机密保存**：`GET /api/web/secrets` 仅返回非敏感字段与 `hasClientSecret`/`hasMasterPassword` 等布尔标记；`POST /api/web/secrets` 接收 `host/grantType/scope/clientId/clientSecret/email/masterPassword/storageMode/targetName`，响应绝不回显机密。`storageMode=windows_cred` 时服务端强制要求非空 `targetName`；填写主密码则 `CredWriteW` 写入/更新，留空则读取并复用该 TargetName 下已有凭据（校验 UserName 与邮箱一致，不覆盖）。该模式下主密码**绝不写入 SQLite**，`client_secret` 仍以 `.env` 密钥 AES-256-GCM 加密存 SQLite。`POST /api/web/secrets/cleanup-env`（登录会话保护）仅在 SQLite 已保存完整可用配置且主密码可解析时，调用 `config.RemoveEnvKeys` 删除 `.env` 中的旧版明文 `client_secret`/`target_name` 行（保留 `VW_PRUNE_ENC_KEY` 与其他行，不返回也不记录字段值）；未保存配置或配置不完整时拒绝清理。
- **二级密码**：`POST /api/web/secondary-password` 设置/修改（已有二级密码时必须校验旧二级密码；新密码 ≥ 8 字符且不能为 `admin`）。`POST /api/web/execute` 在 `confirmText=="YES"` 校验之后、**消耗一次性预览票据之前**校验二级密码：未设置返回 `403 code=secondary_password_not_set`，错误返回 `403 code=bad_secondary_password` 且不作废票据，连续 5 次失败锁定 1 分钟返回 `429`。CLI 真实删除同样必须校验二级密码（`--secondary-password` / `VW_PRUNE_SECONDARY_PASSWORD` / 终端交互输入），Dry-Run 只读预览不需要二级密码。
- **防爆破限流**：登录与二级密码均按客户端 IP 统计失败次数，1 分钟内 5 次失败后锁定 1 分钟返回 `429 too_many_attempts`。

## 7. 机密信息与凭据安全（最高优先级红线）

### 7.1 密钥放置决策（已定方案）

- `.env` 主键为 **`VW_PRUNE_ENC_KEY`**（本地 256 位随机加密密钥，推荐留空由首次 `--web` 自动生成并写回，权限 `0600`，永不打印）。也可接受 64 位 hex、32 字节 base64 或口令字符串（SHA-256 域分离派生 32 字节）。
- 机密（主密码、`client_secret`）使用 `VW_PRUNE_ENC_KEY` 以 **AES-256-GCM**（随机 96 位 nonce，AAD 分别绑定 `vw-prune:sqlite:master_password:v1` / `vw-prune:sqlite:client_secret:v1`）加密后存入本地 SQLite `credentials_config` 表。**密钥绝不存入 SQLite，也不由登录密码或二级密码派生**（理由：密钥与密文分离、256 位随机密钥抗离线爆破、改密无需重加密、CLI 可独立解密、二级密码职责单一可独立轮换）。
- `VW_PRUNE_ENC_KEY` 丢失后 SQLite 机密不可恢复，只能重新在 WebUI 填写；`.env` 与 `*.db` 均必须被 `.gitignore` 忽略。
- `.env` 中的 `host`、`client_id`、`client_secret`、`scope`、`grant_type`、`target_name` 仅作为旧版回退保留（可选，不再必填）。

**必须遵守：**

- **永不回显机密**：`client_secret`、`masterPassword`（含其在 CredentialBlob 中的编码）、`access_token`、派生出的 `masterKey`/`encKey`/`macKey`/`userKey`、登录密码、二级密码、`VW_PRUNE_ENC_KEY` 等，一律不得打印到 stdout/stderr、日志、错误信息、调试 `fmt.Printf`、`log.Printf`、`%v` 结构体转储、测试失败消息或 panic 堆栈自定义信息中。
- **包括注释与提交**：不得在源码注释、README、测试 fixture、commit message 或 git 历史中写入任何真实机密。测试只用随机生成的假密钥与 `example.com` 邮箱。
- **仅内存按需加载**：从 `.env`、SQLite 与 Windows 凭据管理器读取机密后只在内存变量中使用；不写临时文件、不写缓存；用完调用内建 `clear()`（Go 1.21+）清零密钥字节切片。注意 Go string 不可变，密码转 `[]byte` 后清理切片，减少字符串副本。`vaultSession.close()` 必须清空 `secrets` 并关闭 SQLite。
- **SQLite 中不得出现明文机密**：密码/二级密码仅存 PBKDF2-SHA256 哈希；主密码与 `client_secret` 仅存 AES-256-GCM 密文；`windows_cred` 模式下 `master_password_enc` 必须为空字符串。
- **工具调用也禁止泄密**：AI 代理排查 `.env` 或 Windows 凭据时，只读取键名、目标名或长度等元数据；不得用 `cat .env`、`echo $client_secret`、打印完整 CredentialBlob 等方式把机密带入上下文或输出。
- **`.gitignore`**：`.env`、`vw-prune.db*`、`*.db`、`*.sqlite*` 必须保持被忽略；提交前运行 `git status` / `git check-ignore -v .env` 核对暂存区不含 `.env` 或任何本地凭据/数据库文件。

## 8. HTTP 与测试要求

- HTTP 客户端设置合理超时（例如 `&http.Client{Timeout: 30 * time.Second}`）；`prelogin` 与 OAuth token 请求走 HTTPS（本地 `httptest` 测试除外）。
- 请求检查 HTTP 状态码（2xx 才算成功），非 2xx 返回包含状态码与接口路径的错误（不要原样回显可能含敏感信息的完整响应体或请求头）。
- **必做单元测试（`crypto_test.go`）**：
  1. HKDF 校验：确认使用 `hkdf.Expand` 而非 `hkdf.New`（用已知固定向量断言派生的 `encKey`/`macKey`）。
  2. CipherString 往返与验签：随机生成 64 字节密钥，构造 `2.iv|ct|mac`，验证还原原文；篡改 MAC 任意 1 字节必须报错；篡改 ct 也必须因验签失败而报错。
  3. 级联前缀边界：`"work"` 命中 `"work"`、`"work/sub"`，不命中 `"workshop"`。
- 补充建议测试：PKCS#7 非法填充拒绝、Argon2id 与 PBKDF2 派生长度、`SyncResp` JSON 字段映射（含 `folderId`/`deletedDate` 为 `null`）、500 分批边界（如 1001 个 ID 分为 500/500/1）、删除顺序（先 Cipher 后 Folder 且 Folder 深度降序，可用 `httptest.Server` 记录请求序列断言）。
- **WebUI 接口测试（基于 `httptest` 直接测 handler）**：无 `X-VW-Token` 或错误 token 返回 `401`；`Origin` 跨域写请求被拒；`/api/web/preview` 在上游只读接口 mock 下返回正确匹配结果且**上游写请求计数为 0**；`/api/web/execute` 在 `confirmText != "YES"`、`previewId` 不存在/已过期/重复使用（重放）时均拒绝执行且上游写请求计数为 0；正常执行路径验证上游调用顺序（先 Cipher 后 Folder、深度降序、每批 ≤ 500）；响应 JSON 中不包含密码/token 字段；安全响应头（CSP、no-store、nosniff）存在。
- **本分支新增必测项**：`internal/store` 默认 `admin` 强制改密与持久化、原始 SQLite 文件不含明文密码/主密码/`client_secret`、错误 `.env` 密钥无法解密且不泄密、二级密码生命周期；`internal/webui` 登录 401/强制改密 403、改密撤销其他会话、登录与二级密码限流、`windows_cred` 缺 TargetName 拒绝、机密接口响应不回显、二级密码未设置/错误/正确三态与票据不被错误尝试消耗、静态页面无 `innerHTML`/`localStorage`/`sessionStorage`/`document.cookie`；`main` 包验证 `.env` 密钥自动生成、SQLite 加密模式与 Windows 凭据模式（含留空复用已有凭据）、CLI 真实删除必须二级密码而 Dry-Run 不需要。
- **严禁对真实生产 Vaultwarden 实例做真实删除测试**。集成测试使用 `httptest.NewServer` 模拟全部接口；提交前运行 `gofmt -l .` 与 `go test ./...` 确保通过。

## 9. CI 与 Git 协作约定（铁律）

- 只提交代码、测试与文档；提交前检查暂存内容无 `.env`、无凭据、无编译产物，并做机密字符串泄漏比对（`client_secret`、主密码等绝不进入 diff/commit）。
- **严禁直接 push 或 commit 到 `main` 分支**（本地 `main` 始终保持与 `origin/main` 同步，不在本地 `main` 上开发）。仓库真实远端为 `origin` -> `tiankongzhise/vw-prune`。
- **唯一允许的合入流程**：切功能分支（`feat/...` / `fix/...`）开发 -> 本地跑通 `gofmt`、`go vet`、`go test -race ./...`（本机需 `CGO_ENABLED=1`）与跨平台编译 -> push **功能分支** -> 创建 Pull Request（`base: main`） -> 等待 GitHub Actions CI 全部通过（特别是聚合检查 **`ci-passed`** 为 `success`） -> **CI 通过后才 merge 进 `main`**。若 CI 失败，在功能分支修复并追加提交重新 push，绝不绕过 CI 强合。
- 未经用户明确要求，不要执行破坏性 git 操作（`reset --hard`、强推 `--force` 等）。
- 修改密码学、匹配或删除逻辑时，同步更新本文件、`README.md`、`vaultwarden-go-minimal-decrypt-spec.md` 与对应测试。
