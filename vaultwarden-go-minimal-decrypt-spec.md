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
