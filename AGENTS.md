# AGENTS.md

本文件面向在本仓库中工作的开发者与 AI 编码代理。实现任何代码前，请先阅读 `vaultwarden-go-minimal-decrypt-spec.md`（需求与密码学事实来源）。

## 1. 项目目标与范围

- **目标**：纯 Go、单一静态二进制工具 `vw-prune`，不依赖任何外部 CLI（禁止调用 `bw`、`openssl`、`curl` 等外部进程）。
- **功能**：获取 `access_token` -> 拉取 Vaultwarden 数据 -> 本地解密个人文件夹名与条目名 -> 按路径前缀/正则级联匹配 -> 批量软删除（进回收站）或硬删除。
- **非目标（不要实现）**：组织密钥体系 / RSA 私钥、附件、TOTP、完整客户端同步协议。组织 Cipher（`organizationId != nil`）无法用个人 `UserKey` 解密时，跳过名称解密或仅按 `folderId` 过滤。
- **当前阶段**：仓库已具备 Spec 与文档，核心 Go 代码待实现。

## 2. 依赖与技术红线

- **Go 版本**：1.22+（`go.mod` 声明 `go 1.22` 或更高兼容版本）。
- **允许的依赖**：
  - 标准库（如 `crypto/aes`、`crypto/cipher`、`crypto/hmac`、`crypto/sha256`、`encoding/base64`、`encoding/json`、`encoding/binary`、`net/http`、`net/url`、`strings`、`sort`、`regexp`、`syscall`、`unsafe` 等）。
  - 仅 `golang.org/x/crypto` 下的 `pbkdf2`、`argon2`、`hkdf`（以及间接引入的 `golang.org/x/crypto/internal/...` 和 `golang.org/x/sys` 传递依赖）。
- **不要**为读取 Windows 凭据引入 `go-keyring`、WMI 封装库或 PowerShell 子进程。使用标准库 `syscall.NewLazyDLL("advapi32.dll")` 调用 `CredReadW` 与 `CredFree`（CRED_TYPE_GENERIC = 1），用完必须调用 `CredFree`。
- Windows 上 `cmdkey` 写入的通用凭据 `CredentialBlob` 是 **UTF-16LE** 字节（可能带末尾 `\x00\x00`）：读取后去除末尾 NUL，按 UTF-16LE 解码为字符串；若长度为奇数或解码异常可回退 UTF-8 处理。`UserName` 即 `email`，Blob 解码结果即 `masterPassword`。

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

### 3.4 UserKey 与名称解密

- 用 `(encKey, macKey)` 解密 `profile.key` 得到 `userKey`（必须长度为 64），`userEncKey = userKey[:32]`，`userMacKey = userKey[32:64]`。
- 用 `(userEncKey, userMacKey)` 解密 `folders[].name` 和 `ciphers[].name`。
- 名称解密失败的单个 Cipher（例如组织条目）：按规范跳过名称解密，不要因此让整个同步/匹配崩溃，但文件夹自身名称解密失败建议报错以便用户排查。

## 4. `/api/sync` 最小结构

```go
type SyncResp struct {
    Profile struct {
        Key string `json:"key"`
    } `json:"profile"`
    Folders []struct {
        ID   string `json:"id"`
        Name string `json:"name"`
    } `json:"folders"`
    Ciphers []struct {
        ID             string  `json:"id"`
        FolderID       *string `json:"folderId"`
        OrganizationID *string `json:"organizationId"`
        Name           string  `json:"name"`
        DeletedDate    *string `json:"deletedDate"`
    } `json:"ciphers"`
}
```

注意 JSON tag 全部为小写 camelCase（`name`、`folderId`、`organizationId`、`deletedDate`、`key`）。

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

## 6. 机密信息与凭据安全（最高优先级红线）

本地 `.env` 键：`host`、`client_id`、`client_secret`、`scope`、`grant_type`、`target_name`。
其中 `target_name` 指向 Windows 凭据管理器 Generic Credential（`UserName` = `email`，`CredentialBlob` = `masterPassword`）。

**必须遵守：**

- **永不回显机密**：`client_secret`、`masterPassword`（含其在 CredentialBlob 中的编码）、`access_token`、派生出的 `masterKey`/`encKey`/`macKey`/`userKey` 等，一律不得打印到 stdout/stderr、日志、错误信息、调试 `fmt.Printf`、`log.Printf`、`%v` 结构体转储、测试失败消息或 panic 堆栈自定义信息中。
- **包括注释与提交**：不得在源码注释、README、测试 fixture、commit message 或 git 历史中写入任何真实机密。测试只用随机生成的假密钥与 `example.com` 邮箱。
- **仅内存按需加载**：从 `.env` 与 Windows 凭据管理器读取机密后只在内存变量中使用；不写临时文件、不写缓存、不落盘；用完调用内建 `clear()`（Go 1.21+）清零密钥字节切片。注意 Go string 不可变，密码转 `[]byte` 后清理切片，减少字符串副本。
- **工具调用也禁止泄密**：AI 代理排查 `.env` 或 Windows 凭据时，只读取键名、目标名或长度等元数据；不得用 `cat .env`、`echo $client_secret`、打印完整 CredentialBlob 等方式把机密带入上下文或输出。
- **`.gitignore`**：`.env` 必须保持被忽略；提交前运行 `git status` / `git check-ignore -v .env` 核对暂存区不含 `.env` 或任何本地凭据文件。

## 7. HTTP 与测试要求

- HTTP 客户端设置合理超时（例如 `&http.Client{Timeout: 30 * time.Second}`）；`prelogin` 与 OAuth token 请求走 HTTPS（本地 `httptest` 测试除外）。
- 请求检查 HTTP 状态码（2xx 才算成功），非 2xx 返回包含状态码与接口路径的错误（不要原样回显可能含敏感信息的完整响应体或请求头）。
- **必做单元测试（`crypto_test.go`）**：
  1. HKDF 校验：确认使用 `hkdf.Expand` 而非 `hkdf.New`（用已知固定向量断言派生的 `encKey`/`macKey`）。
  2. CipherString 往返与验签：随机生成 64 字节密钥，构造 `2.iv|ct|mac`，验证还原原文；篡改 MAC 任意 1 字节必须报错；篡改 ct 也必须因验签失败而报错。
  3. 级联前缀边界：`"work"` 命中 `"work"`、`"work/sub"`，不命中 `"workshop"`。
- 补充建议测试：PKCS#7 非法填充拒绝、Argon2id 与 PBKDF2 派生长度、`SyncResp` JSON 字段映射（含 `folderId`/`deletedDate` 为 `null`）、500 分批边界（如 1001 个 ID 分为 500/500/1）、删除顺序（先 Cipher 后 Folder 且 Folder 深度降序，可用 `httptest.Server` 记录请求序列断言）。
- **严禁对真实生产 Vaultwarden 实例做真实删除测试**。集成测试使用 `httptest.NewServer` 模拟全部接口；提交前运行 `gofmt -l .` 与 `go test ./...` 确保通过。

## 8. Git 与协作约定

- 只提交代码、测试与文档；提交前检查暂存内容无 `.env`、无凭据、无编译产物。
- 未经用户明确要求，**不要 push**，不要执行破坏性 git 操作（`reset --hard`、强推等）。
- 修改密码学、匹配或删除逻辑时，同步更新本文件、`README.md` 与对应测试。
