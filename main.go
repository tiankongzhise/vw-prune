package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/config"
	"github.com/tiankongzhise/vw-prune/internal/cred"
	"github.com/tiankongzhise/vw-prune/internal/store"
	"github.com/tiankongzhise/vw-prune/internal/vault"
	"github.com/tiankongzhise/vw-prune/internal/webui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("vw-prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		webMode        = fs.Bool("web", false, "start the embedded local WebUI server")
		listFolders    = fs.Bool("list-folders", false, "list decrypted personal folders with direct item counts (read-only)")
		listenAddr     = fs.String("listen", "127.0.0.1:0", "listen address for WebUI (default 127.0.0.1:0)")
		allowRemoteWeb = fs.Bool("allow-remote-web", false, "allow binding WebUI to a non-loopback address (dangerous)")
		openBrowser    = fs.Bool("open-browser", false, "open the WebUI URL in the default browser automatically after startup")
		envFile        = fs.String("env-file", ".env", "path to .env configuration file")
		dbPath         = fs.String("db", "vw-prune.db", "path to local SQLite database for WebUI auth and encrypted secrets")
		target         = fs.String("target", "", "target folder path prefix (includes target + '/' subfolders)")
		regexPattern   = fs.String("regex", "", "regex pattern matched against decrypted folder paths")
		includeDeleted = fs.Bool("include-deleted", false, "include items already in trash (deletedDate != null)")
		hard           = fs.Bool("hard", false, "hard delete permanently instead of soft-deleting to trash")
		confirm        = fs.Bool("confirm", false, "execute deletion directly (skips dry-run-only and interactive YES prompt)")
		dryRun         = fs.Bool("dry-run", true, "dry-run only (default true); set --dry-run=false to be prompted for YES")
		secondaryPass  = fs.String("secondary-password", "", "secondary password required for real deletion (or env VW_PRUNE_SECONDARY_PASSWORD; prompted if omitted)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *webMode {
		if *target != "" || *regexPattern != "" || *listFolders {
			return errors.New("do not pass --target, --regex or --list-folders with --web; use the folder browser in the page")
		}
		return runWeb(ctx, *listenAddr, *allowRemoteWeb, *openBrowser, *envFile, *dbPath, stdout)
	}
	if *openBrowser {
		return errors.New("--open-browser can only be used together with --web")
	}
	if *listFolders {
		if *target != "" || *regexPattern != "" || *confirm {
			return errors.New("--list-folders is read-only and cannot be combined with --target, --regex or --confirm")
		}
		session := &vaultSession{envPath: *envFile, dbPath: *dbPath}
		defer session.close()
		return runListFolders(ctx, session, stdout)
	}

	if *target != "" && *regexPattern != "" {
		return errors.New("use either --target or --regex, not both")
	}
	matchOpts := vault.MatchOptions{Target: *target, Mode: "prefix", IncludeDeleted: *includeDeleted}
	if *regexPattern != "" {
		matchOpts.Target = *regexPattern
		matchOpts.Mode = "regex"
	}
	if strings.TrimSpace(matchOpts.Target) == "" {
		return errors.New("a target is required in CLI mode: pass --target <folderPath> or --regex <pattern> (or use --web)")
	}
	session := &vaultSession{envPath: *envFile, dbPath: *dbPath}
	defer session.close()
	return runCLI(ctx, session, matchOpts, *hard, *confirm, *dryRun, *secondaryPass, stdout, stdin)
}

// resolvedSecrets holds connection settings and secrets in memory only.
// Never log or serialize this struct.
type resolvedSecrets struct {
	Host           string
	GrantType      string
	Scope          string
	ClientID       string
	ClientSecret   string
	Email          string
	MasterPassword string
	StorageMode    string
	TargetName     string
}

// vaultSession resolves secrets from the local SQLite store (encrypted with the
// .env key, or Windows Credential Manager when configured in WebUI) and falls
// back to legacy .env + Windows Credential Manager entries. Secrets live in
// memory only and are cleared on close().
type vaultSession struct {
	envPath         string
	dbPath          string
	readCred        func(target string) (string, []byte, error)
	writeCred       func(target, username string, secret []byte) error
	verifySecondary func(password string) error

	mu      sync.Mutex
	cfg     *config.Config
	st      *store.Store
	secrets *resolvedSecrets
	credOK  bool
	dv      *vault.DecryptedVault
	client  *vault.Client
}

func (s *vaultSession) readGeneric(target string) (string, []byte, error) {
	if s.readCred != nil {
		return s.readCred(target)
	}
	return cred.ReadGeneric(target)
}

func (s *vaultSession) writeGeneric(target, username string, secret []byte) error {
	if s.writeCred != nil {
		return s.writeCred(target, username, secret)
	}
	return cred.WriteGeneric(target, username, secret)
}

func (s *vaultSession) dbFile() string {
	if strings.TrimSpace(s.dbPath) == "" {
		return "vw-prune.db"
	}
	return s.dbPath
}

// openStoreLocked opens the SQLite database lazily. Caller holds s.mu.
func (s *vaultSession) openStoreLocked() error {
	if s.st != nil {
		return nil
	}
	st, err := store.Open(s.dbFile())
	if err != nil {
		return fmt.Errorf("打开本地 SQLite 数据库失败: %w", err)
	}
	s.st = st
	return nil
}

// loadConfigLocked reads .env. Caller holds s.mu.
func (s *vaultSession) loadConfigLocked() (*config.Config, error) {
	cfg, err := config.Load(s.envPath)
	if err != nil {
		return nil, err
	}
	s.cfg = cfg
	return cfg, nil
}

// ensureSecretsLoadedLocked resolves all secrets into s.secrets.
// Caller holds s.mu and passes an already loaded cfg.
func (s *vaultSession) ensureSecretsLoadedLocked(cfg *config.Config) error {
	if err := s.openStoreLocked(); err != nil {
		return err
	}
	row, err := s.st.LoadCredentialConfig(cfg.EncKey)
	if err != nil {
		return fmt.Errorf("读取 SQLite 加密机密失败（请检查 .env 中 VW_PRUNE_ENC_KEY 是否与保存时一致）: %w", err)
	}
	var sec resolvedSecrets
	if row != nil {
		sec.Host = strings.TrimRight(strings.TrimSpace(row.Host), "/")
		sec.GrantType = row.GrantType
		sec.Scope = row.Scope
		sec.ClientID = row.ClientID
		sec.ClientSecret = row.ClientSecret
		sec.Email = strings.TrimSpace(row.Email)
		sec.StorageMode = row.StorageMode
		sec.TargetName = strings.TrimSpace(row.TargetName)
		sec.MasterPassword = row.MasterPassword
		if sec.Host == "" {
			sec.Host = cfg.Host
		}
		if sec.GrantType == "" {
			sec.GrantType = cfg.GrantType
		}
		if sec.Scope == "" {
			sec.Scope = cfg.Scope
		}
		if sec.ClientID == "" {
			sec.ClientID = cfg.ClientID
		}
		if sec.ClientSecret == "" {
			sec.ClientSecret = cfg.ClientSecret
		}
		if sec.StorageMode == store.StorageModeWindowsCred {
			target := sec.TargetName
			if target == "" {
				target = strings.TrimSpace(cfg.TargetName)
			}
			if target == "" {
				return errors.New("Windows 凭据存储模式缺少凭据 TargetName，请在 WebUI 中重新填写并保存")
			}
			sec.TargetName = target
			username, blob, rerr := s.readGeneric(target)
			if rerr != nil {
				return fmt.Errorf("读取 Windows 凭据（TargetName=%s）失败: %w", target, rerr)
			}
			if strings.TrimSpace(username) != "" {
				sec.Email = strings.TrimSpace(username)
			}
			sec.MasterPassword = string(blob)
			clear(blob)
		}
	} else {
		// Legacy mode: .env host/client_id/client_secret/target_name + Windows cred.
		sec.Host = cfg.Host
		sec.GrantType = cfg.GrantType
		sec.Scope = cfg.Scope
		sec.ClientID = cfg.ClientID
		sec.ClientSecret = cfg.ClientSecret
		sec.StorageMode = "env_legacy"
		sec.TargetName = strings.TrimSpace(cfg.TargetName)
		if sec.TargetName != "" {
			username, blob, rerr := s.readGeneric(sec.TargetName)
			if rerr != nil {
				return fmt.Errorf("读取 Windows 凭据（TargetName=%s）失败: %w", sec.TargetName, rerr)
			}
			sec.Email = strings.TrimSpace(username)
			sec.MasterPassword = string(blob)
			clear(blob)
		}
	}
	if sec.GrantType == "" {
		sec.GrantType = "client_credentials"
	}
	if sec.Scope == "" {
		sec.Scope = "api"
	}
	if err := validateResolvedSecrets(&sec); err != nil {
		return err
	}
	s.secrets = &sec
	s.credOK = true
	return nil
}

func validateResolvedSecrets(sec *resolvedSecrets) error {
	var missing []string
	if sec.Host == "" {
		missing = append(missing, "host（Vaultwarden 地址）")
	}
	if sec.ClientID == "" {
		missing = append(missing, "client_id")
	}
	if sec.ClientSecret == "" {
		missing = append(missing, "client_secret")
	}
	if sec.Email == "" {
		missing = append(missing, "email（账号邮箱）")
	}
	if sec.MasterPassword == "" {
		missing = append(missing, "主密码")
	}
	if len(missing) > 0 {
		return fmt.Errorf("机密配置不完整，缺少：%s（请在 WebUI 中填写并保存，或配置 .env + Windows 凭据）", strings.Join(missing, "、"))
	}
	return nil
}

// ensureSecretsLoaded loads and validates secrets, acquiring s.mu.
func (s *vaultSession) ensureSecretsLoaded() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil {
		if _, err := s.loadConfigLocked(); err != nil {
			return err
		}
	}
	return s.ensureSecretsLoadedLocked(s.cfg)
}

func (s *vaultSession) status(ctx context.Context) webui.StatusResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := webui.StatusResponse{}
	cfg, err := config.Load(s.envPath)
	if err != nil {
		st.Message = "读取 .env 失败，请确认存在有效的 .env 文件。"
		return st
	}
	s.cfg = cfg
	st.EnvLoaded = len(cfg.EncKey) == 32
	st.Host = cfg.Host
	st.ClientIDConfigured = cfg.ClientID != ""

	if err := s.ensureSecretsLoadedLocked(cfg); err != nil {
		st.CredentialFound = false
		if s.st != nil {
			if row, rerr := s.st.LoadCredentialConfig(cfg.EncKey); rerr == nil && row != nil {
				st.Host = row.Host
				st.StorageMode = row.StorageMode
				st.TargetName = row.TargetName
				st.ClientIDConfigured = row.ClientID != ""
				if strings.TrimSpace(row.Email) != "" {
					st.MaskedEmail = cred.MaskEmail(row.Email)
				}
			}
		}
		st.Message = err.Error()
		return st
	}
	st.CredentialFound = true
	st.Host = s.secrets.Host
	st.StorageMode = s.secrets.StorageMode
	st.TargetName = s.secrets.TargetName
	st.ClientIDConfigured = s.secrets.ClientID != ""
	st.MaskedEmail = cred.MaskEmail(s.secrets.Email)
	switch s.secrets.StorageMode {
	case store.StorageModeWindowsCred:
		st.Message = fmt.Sprintf("凭据已在内存中就绪：主密码来自 Windows 凭据管理器（TargetName=%s）；client_secret 以 .env 密钥 AES-256-GCM 加密存于本地 SQLite（均未回显明文）。", s.secrets.TargetName)
	case store.StorageModeSQLite:
		st.Message = "凭据已在内存中就绪：主密码与 client_secret 均以 .env 密钥 AES-256-GCM 加密存于本地 SQLite（未回显明文）。"
	default:
		st.Message = "凭据已在内存中就绪（旧版 .env + Windows 凭据管理器回退模式，未回显明文）。"
	}
	return st
}

// GetSecrets returns non-sensitive metadata for the WebUI secrets form.
// It never returns master password or client_secret values.
func (s *vaultSession) GetSecrets(ctx context.Context) (webui.SecretsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.loadConfigLocked()
	if err != nil {
		return webui.SecretsView{}, fmt.Errorf("读取 .env 失败: %w", err)
	}
	if err := s.openStoreLocked(); err != nil {
		return webui.SecretsView{}, err
	}
	view := webui.SecretsView{
		Host:               cfg.Host,
		GrantType:          cfg.GrantType,
		Scope:              cfg.Scope,
		ClientID:           cfg.ClientID,
		StorageMode:        store.StorageModeSQLite,
		TargetName:         cfg.TargetName,
		HasClientSecret:    cfg.ClientSecret != "",
		WindowsCredSupport: runtime.GOOS == "windows",
	}
	row, err := s.st.LoadCredentialConfig(cfg.EncKey)
	if err != nil {
		return webui.SecretsView{}, fmt.Errorf("读取 SQLite 加密机密失败（请检查 .env 中 VW_PRUNE_ENC_KEY）: %w", err)
	}
	if row != nil {
		view.Host = row.Host
		view.GrantType = row.GrantType
		view.Scope = row.Scope
		view.ClientID = row.ClientID
		view.Email = row.Email
		view.StorageMode = row.StorageMode
		view.TargetName = row.TargetName
		view.HasClientSecret = row.ClientSecret != ""
		view.HasMasterPassword = row.MasterPassword != ""
		view.LegacyEnvPlaintext = cfg.ClientSecret != "" || cfg.TargetName != ""
		if row.StorageMode == store.StorageModeWindowsCred {
			view.HasMasterPassword = false
			if row.TargetName != "" {
				_, blob, rerr := s.readGeneric(row.TargetName)
				if rerr == nil && len(blob) > 0 {
					view.HasMasterPassword = true
				}
				clear(blob)
			}
		}
	}
	return view, nil
}

// CleanupLegacyEnvSecrets removes legacy plaintext secret keys (client_secret,
// target_name) from .env, but only after a complete WebUI-saved configuration
// exists in SQLite. It refuses to touch .env when no saved config exists or
// required fields are missing, so the fallback configuration is never lost.
// Values are never returned or logged.
func (s *vaultSession) CleanupLegacyEnvSecrets(ctx context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.loadConfigLocked()
	if err != nil {
		return nil, fmt.Errorf("读取 .env 失败: %w", err)
	}
	if err := s.openStoreLocked(); err != nil {
		return nil, err
	}
	row, err := s.st.LoadCredentialConfig(cfg.EncKey)
	if err != nil {
		return nil, fmt.Errorf("读取 SQLite 已保存配置失败（请检查 .env 中 VW_PRUNE_ENC_KEY）: %w", err)
	}
	if row == nil {
		return nil, errors.New("尚未在 WebUI 中保存机密配置，不能清理 .env 中的旧版明文机密字段")
	}
	if strings.TrimSpace(row.Host) == "" || strings.TrimSpace(row.ClientID) == "" ||
		strings.TrimSpace(row.Email) == "" || row.ClientSecret == "" {
		return nil, errors.New("SQLite 中已保存的机密配置不完整，请先在 WebUI 中重新保存完整配置后再清理 .env")
	}
	switch row.StorageMode {
	case store.StorageModeSQLite:
		if row.MasterPassword == "" {
			return nil, errors.New("SQLite 中尚未保存主密码，请先在 WebUI 中保存完整配置后再清理 .env")
		}
	case store.StorageModeWindowsCred:
		if strings.TrimSpace(row.TargetName) == "" {
			return nil, errors.New("SQLite 中缺少 Windows 凭据 TargetName，请先在 WebUI 中重新保存完整配置")
		}
	default:
		return nil, errors.New("SQLite 中的存储方式无效，请先在 WebUI 中重新保存配置")
	}
	// Verify the saved config resolves end-to-end before deleting fallback fields.
	if err := s.ensureSecretsLoadedLocked(cfg); err != nil {
		return nil, fmt.Errorf("当前已保存的机密配置不可用，未清理 .env: %w", err)
	}
	removed, err := config.RemoveEnvKeys(s.envPath, config.LegacySecretEnvKeys...)
	if err != nil {
		return nil, err
	}
	if len(removed) == 0 {
		return []string{}, nil
	}
	newCfg, err := s.loadConfigLocked()
	if err != nil {
		return removed, fmt.Errorf(".env 已清理但重新读取失败: %w", err)
	}
	if err := s.ensureSecretsLoadedLocked(newCfg); err != nil {
		return removed, fmt.Errorf(".env 已清理但重新加载机密失败: %w", err)
	}
	return removed, nil
}

// SaveSecrets validates and stores secrets entered in the WebUI:
//   - storageMode=sqlite: both master password and client_secret are encrypted
//     with the .env AES-256 key (AES-256-GCM) and stored in local SQLite.
//   - storageMode=windows_cred: master password is written to Windows Credential
//     Manager under the explicitly supplied TargetName (UserName=email,
//     CredentialBlob=UTF-16LE master password); SQLite never stores the master
//     password in this mode. client_secret is still encrypted in SQLite.
func (s *vaultSession) SaveSecrets(ctx context.Context, in webui.SecretsInput) (webui.SecretsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.loadConfigLocked()
	if err != nil {
		// .env may not exist yet (e.g. CLI-less first save); EnsureEncKey creates it.
		if _, _, kerr := config.EnsureEncKey(s.envPath); kerr != nil {
			return webui.SecretsView{}, fmt.Errorf("读取或初始化 .env 失败: %w", kerr)
		}
		cfg, err = s.loadConfigLocked()
		if err != nil {
			return webui.SecretsView{}, fmt.Errorf("读取 .env 失败: %w", err)
		}
	}
	if len(cfg.EncKey) != 32 {
		key, _, kerr := config.EnsureEncKey(s.envPath)
		if kerr != nil {
			return webui.SecretsView{}, fmt.Errorf(".env 加密密钥初始化失败: %w", kerr)
		}
		cfg.EncKey = key
	}
	if err := s.openStoreLocked(); err != nil {
		return webui.SecretsView{}, err
	}
	existing, err := s.st.LoadCredentialConfig(cfg.EncKey)
	if err != nil {
		return webui.SecretsView{}, fmt.Errorf("读取现有 SQLite 机密失败（请检查 .env 中 VW_PRUNE_ENC_KEY）: %w", err)
	}

	clientSecret := in.ClientSecret
	if clientSecret == "" {
		switch {
		case existing != nil && existing.ClientSecret != "":
			clientSecret = existing.ClientSecret
		case s.secrets != nil && s.secrets.ClientSecret != "":
			clientSecret = s.secrets.ClientSecret
		case cfg.ClientSecret != "":
			clientSecret = cfg.ClientSecret
		default:
			return webui.SecretsView{}, errors.New("首次保存请填写 client_secret")
		}
	}

	mode := in.StorageMode
	if mode != store.StorageModeSQLite && mode != store.StorageModeWindowsCred {
		return webui.SecretsView{}, errors.New("storageMode 只能为 sqlite 或 windows_cred")
	}
	targetName := strings.TrimSpace(in.TargetName)
	masterPassword := in.MasterPassword

	switch mode {
	case store.StorageModeSQLite:
		if masterPassword == "" {
			switch {
			case existing != nil && existing.StorageMode == store.StorageModeSQLite && existing.MasterPassword != "":
				masterPassword = existing.MasterPassword
			case s.secrets != nil && s.secrets.MasterPassword != "" && (existing == nil || existing.StorageMode == store.StorageModeSQLite):
				masterPassword = s.secrets.MasterPassword
			default:
				return webui.SecretsView{}, errors.New("切换为 SQLite 加密存储时请填写主密码（原 Windows 凭据中的主密码不会自动迁移）")
			}
		}
	case store.StorageModeWindowsCred:
		if targetName == "" {
			return webui.SecretsView{}, errors.New("选择 Windows 凭据存储时必须明确填写凭据 TargetName")
		}
		if masterPassword != "" {
			if werr := s.writeGeneric(targetName, in.Email, []byte(masterPassword)); werr != nil {
				return webui.SecretsView{}, fmt.Errorf("写入 Windows 凭据管理器失败（TargetName=%s）: %w", targetName, werr)
			}
		} else {
			user, blob, rerr := s.readGeneric(targetName)
			if rerr != nil || len(blob) == 0 {
				clear(blob)
				return webui.SecretsView{}, fmt.Errorf("未能在 Windows 凭据管理器中读取 TargetName=%s 的已有凭据，请填写主密码以写入新凭据，或检查 TargetName", targetName)
			}
			existingUser := strings.TrimSpace(user)
			if existingUser != "" && in.Email != "" && !strings.EqualFold(existingUser, in.Email) {
				clear(blob)
				return webui.SecretsView{}, fmt.Errorf("TargetName=%s 的已有凭据 UserName 与填写的邮箱不一致；请核对邮箱，或填写主密码覆盖写入", targetName)
			}
			masterPassword = string(blob)
			clear(blob)
		}
	}

	toSave := &store.CredentialConfig{
		Host:           strings.TrimRight(strings.TrimSpace(in.Host), "/"),
		GrantType:      in.GrantType,
		Scope:          in.Scope,
		ClientID:       in.ClientID,
		TargetName:     targetName,
		Email:          strings.TrimSpace(in.Email),
		StorageMode:    mode,
		MasterPassword: masterPassword,
		ClientSecret:   clientSecret,
	}
	if mode == store.StorageModeWindowsCred {
		// Ensure the master password is never persisted in SQLite in this mode.
		toSave.MasterPassword = ""
	}
	if err := s.st.SaveCredentialConfig(toSave, cfg.EncKey); err != nil {
		return webui.SecretsView{}, fmt.Errorf("保存加密机密到 SQLite 失败: %w", err)
	}

	// Invalidate cached token/decrypted vault and update in-memory secrets.
	if s.dv != nil {
		s.dv.Clear()
		s.dv = nil
	}
	s.client = nil
	s.secrets = &resolvedSecrets{
		Host:           toSave.Host,
		GrantType:      toSave.GrantType,
		Scope:          toSave.Scope,
		ClientID:       toSave.ClientID,
		ClientSecret:   clientSecret,
		Email:          toSave.Email,
		MasterPassword: masterPassword,
		StorageMode:    mode,
		TargetName:     targetName,
	}
	if s.secrets.GrantType == "" {
		s.secrets.GrantType = "client_credentials"
	}
	if s.secrets.Scope == "" {
		s.secrets.Scope = "api"
	}
	s.credOK = true

	return webui.SecretsView{
		Host:               s.secrets.Host,
		GrantType:          s.secrets.GrantType,
		Scope:              s.secrets.Scope,
		ClientID:           s.secrets.ClientID,
		Email:              s.secrets.Email,
		StorageMode:        mode,
		TargetName:         targetName,
		HasClientSecret:    clientSecret != "",
		HasMasterPassword:  masterPassword != "",
		WindowsCredSupport: runtime.GOOS == "windows",
		LegacyEnvPlaintext: cfg.ClientSecret != "" || cfg.TargetName != "",
	}, nil
}

// verifySecondaryPassword checks the secondary password against the local
// SQLite PBKDF2 hash. Required for every real delete operation (WebUI or CLI).
func (s *vaultSession) verifySecondaryPassword(password string) error {
	if s.verifySecondary != nil {
		return s.verifySecondary(password)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.openStoreLocked(); err != nil {
		return err
	}
	ok, err := s.st.VerifySecondaryPassword(password)
	if errors.Is(err, store.ErrSecondaryPasswordNotSet) {
		return errors.New("尚未设置二级密码，请先在 WebUI「安全设置」中设置二级密码后再执行删除")
	}
	if err != nil {
		return fmt.Errorf("校验二级密码失败: %w", err)
	}
	if !ok {
		return errors.New("二级密码错误，未执行删除")
	}
	return nil
}

// connectLocked performs OAuth token fetch on a new API client. Caller holds s.mu.
func (s *vaultSession) connectLocked(ctx context.Context) (*vault.Client, error) {
	if !s.credOK || s.secrets == nil {
		if s.cfg == nil {
			if _, err := s.loadConfigLocked(); err != nil {
				return nil, err
			}
		}
		if err := s.ensureSecretsLoadedLocked(s.cfg); err != nil {
			return nil, err
		}
	}
	if s.client == nil {
		s.client = vault.NewClient(s.secrets.Host, nil)
	}
	if _, err := s.client.EnsureToken(ctx, s.secrets.GrantType, s.secrets.Scope, s.secrets.ClientID, s.secrets.ClientSecret); err != nil {
		return nil, err
	}
	return s.client, nil
}

func (s *vaultSession) syncFresh(ctx context.Context) (*vault.DecryptedVault, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, err := s.connectLocked(ctx)
	if err != nil {
		return nil, err
	}
	dv, err := vault.OpenVault(ctx, client, s.secrets.Email, s.secrets.MasterPassword)
	if err != nil {
		return nil, err
	}
	if s.dv != nil {
		s.dv.Clear()
	}
	s.dv = dv
	return dv, nil
}

// freshExecutor obtains a fresh OAuth token right before write operations.
func (s *vaultSession) freshExecutor(ctx context.Context) (*vault.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connectLocked(ctx)
}

func (s *vaultSession) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dv != nil {
		s.dv.Clear()
		s.dv = nil
	}
	s.secrets = nil
	s.credOK = false
	s.client = nil
	if s.st != nil {
		_ = s.st.Close()
		s.st = nil
	}
}

func runListFolders(ctx context.Context, session *vaultSession, stdout io.Writer) error {
	dv, err := session.syncFresh(ctx)
	if err != nil {
		return err
	}
	cat, err := vault.BuildFolderCatalog(dv)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "=== 个人文件夹列表（共 %d 个，只读视图，未发起任何删除）===\n", cat.FolderCount)
	for _, f := range cat.Folders {
		fmt.Fprintf(stdout, "  - %s  （本级直接条目: %d）\n", f.Name, f.CipherCount)
	}
	fmt.Fprintf(stdout, "\n合计：文件夹内可读非回收站条目 %d 个；未归档可读条目 %d 个；回收站中条目 %d 个（默认不计入）。\n",
		cat.TotalReadableCipherCount, cat.UnfiledCipherCount, cat.TrashFilteredCount)
	if cat.SkippedOrgCount > 0 || cat.SkippedUnreadableCount > 0 {
		fmt.Fprintf(stdout, "已跳过名称无法解密的条目：组织条目 %d 个，其他不可读条目 %d 个。\n", cat.SkippedOrgCount, cat.SkippedUnreadableCount)
	}
	fmt.Fprintln(stdout, "提示：将上面的文件夹路径作为 --target 传入即可生成级联 Dry-Run 预览，例如：./vw-prune --target \"路径\"")
	return nil
}

func runCLI(ctx context.Context, session *vaultSession, opts vault.MatchOptions, hard, confirm, dryRun bool, secondaryPassword string, stdout io.Writer, stdin io.Reader) error {
	dv, err := session.syncFresh(ctx)
	if err != nil {
		return err
	}
	plan, err := vault.BuildPlan(dv, opts)
	if err != nil {
		return err
	}
	defer plan.Clear()

	modeDesc := "软删除（移入回收站）"
	if hard {
		modeDesc = "彻底硬删除（永久删除，不可恢复）"
	}
	fmt.Fprintf(stdout, "=== Dry-Run 预览（目标: %s, 模式: %s）===\n", opts.Target, opts.Mode)
	fmt.Fprintf(stdout, "匹配文件夹 (%d 个)：\n", len(plan.Folders))
	for _, f := range plan.Folders {
		fmt.Fprintf(stdout, "  - %s\n", f.Name)
	}
	fmt.Fprintf(stdout, "待删除条目总数: %d（删除方式：%s）\n", len(plan.Ciphers), modeDesc)
	for _, c := range plan.Ciphers {
		trashTag := ""
		if c.Deleted {
			trashTag = " [回收站中]"
		}
		fmt.Fprintf(stdout, "  - %s  (所属: %s)%s\n", c.Name, c.FolderPath, trashTag)
	}
	if plan.FilteredTrashCount > 0 {
		fmt.Fprintf(stdout, "已过滤回收站条目: %d 个\n", plan.FilteredTrashCount)
	}
	if plan.SkippedOrgCount > 0 {
		fmt.Fprintf(stdout, "已跳过无法解密的组织条目: %d 个\n", plan.SkippedOrgCount)
	}
	if plan.SkippedUnreadableCnt > 0 {
		fmt.Fprintf(stdout, "已跳过无法解密名称的个人条目: %d 个\n", plan.SkippedUnreadableCnt)
	}

	reader := bufio.NewReader(stdin)
	shouldExecute := false
	switch {
	case confirm:
		shouldExecute = true
	case !dryRun:
		fmt.Fprint(stdout, "\n即将执行真实删除！请在终端输入精确的大写 YES 后回车确认（任意其他输入取消）：")
		line, readErr := reader.ReadString('\n')
		answer := strings.TrimRight(line, "\r\n")
		if readErr != nil && line == "" {
			fmt.Fprintln(stdout, "\n未读到输入，已取消。")
			return nil
		}
		if answer == "YES" {
			shouldExecute = true
		} else {
			fmt.Fprintln(stdout, "输入不匹配 YES，已取消，未执行任何删除。")
			return nil
		}
	default:
		fmt.Fprintln(stdout, "\n当前为 Dry-Run 只读预览，未发起任何删除请求。如需真实执行，请显式加 --confirm（或加 --dry-run=false 后输入 YES）。")
		return nil
	}

	if shouldExecute {
		if strings.TrimSpace(secondaryPassword) == "" {
			secondaryPassword = os.Getenv("VW_PRUNE_SECONDARY_PASSWORD")
		}
		if secondaryPassword == "" {
			fmt.Fprint(stdout, "\n请输入二级密码后回车确认（留空或错误将取消，不会执行删除）：")
			line, readErr := reader.ReadString('\n')
			secondaryPassword = strings.TrimRight(line, "\r\n")
			if (readErr != nil && line == "") || secondaryPassword == "" {
				fmt.Fprintln(stdout, "\n未输入二级密码，已取消，未执行任何删除。")
				return nil
			}
		}
		if err := session.verifySecondaryPassword(secondaryPassword); err != nil {
			fmt.Fprintf(stdout, "\n二级密码校验失败：%v\n", err)
			return fmt.Errorf("二级密码校验失败: %w", err)
		}
		client, err := session.freshExecutor(ctx)
		if err != nil {
			return err
		}
		res, err := vault.ExecutePlan(ctx, client, plan, hard, func(stage string, done, total int) {
			if stage == "ciphers" {
				fmt.Fprintf(stdout, "已删除条目进度: %d/%d\n", done, total)
			}
		})
		if res != nil {
			fmt.Fprintf(stdout, "执行统计：已删条目 %d 个，已删文件夹 %d 个，提前中止=%v\n", res.CiphersDeleted, res.FoldersDeleted, res.StoppedEarly)
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, "删除操作全部完成。")
	}
	return nil
}

func runWeb(ctx context.Context, listenAddr string, allowRemoteWeb bool, openBrowser bool, envPath string, dbPath string, stdout io.Writer) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid --listen address: %w", err)
	}
	isLoopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	if !isLoopback {
		if !allowRemoteWeb {
			return errors.New("refusing to bind non-loopback address: WebUI is designed for local use on 127.0.0.1 (pass --allow-remote-web explicitly to override at your own risk)")
		}
		fmt.Fprintln(os.Stderr, "WARNING: binding WebUI to a non-loopback interface; anyone able to reach this port with the session token could trigger deletions.")
	}

	// Ensure .env has a local AES-256 encryption key (auto-generate on first run).
	if _, generated, kerr := config.EnsureEncKey(envPath); kerr != nil {
		return fmt.Errorf("初始化 .env 加密密钥失败: %w", kerr)
	} else if generated {
		fmt.Fprintf(stdout, "未在 %s 中找到 VW_PRUNE_ENC_KEY，已自动生成随机 256 位加密密钥并写入该文件（密钥内容不会显示，请妥善备份）。\n", envPath)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("打开本地 SQLite 数据库失败: %w", err)
	}
	session := &vaultSession{envPath: envPath, dbPath: dbPath, st: st}
	defer session.close()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()

	deps := webui.Dependencies{
		Auth: st,
		StatusFunc: func(ctx context.Context) webui.StatusResponse {
			return session.status(ctx)
		},
		FoldersFunc: func(ctx context.Context) (*vault.FolderCatalog, error) {
			dv, err := session.syncFresh(ctx)
			if err != nil {
				return nil, err
			}
			return vault.BuildFolderCatalog(dv)
		},
		PreviewFunc: func(ctx context.Context, req webui.PreviewRequest) (*vault.DeletePlan, error) {
			dv, err := session.syncFresh(ctx)
			if err != nil {
				return nil, err
			}
			return vault.BuildPlan(dv, vault.MatchOptions{
				Target:         req.Target,
				Mode:           req.Mode,
				IncludeDeleted: req.IncludeDeleted,
			})
		},
		ExecuteFunc: func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error) {
			client, err := session.freshExecutor(ctx)
			if err != nil {
				return nil, err
			}
			return vault.ExecutePlan(ctx, client, plan, hard, nil)
		},
		SecretsGetFunc: func(ctx context.Context) (webui.SecretsView, error) {
			return session.GetSecrets(ctx)
		},
		SecretsSaveFunc: func(ctx context.Context, in webui.SecretsInput) (webui.SecretsView, error) {
			return session.SaveSecrets(ctx, in)
		},
		CleanupLegacyEnvFunc: func(ctx context.Context) ([]string, error) {
			return session.CleanupLegacyEnvSecrets(ctx)
		},
		ShutdownFunc: func() {
			// Clear decrypted keys and master password from memory immediately,
			// then cancel the server context to trigger graceful HTTP shutdown.
			session.close()
			cancelSrv()
		},
	}

	ws, err := webui.NewServer("", deps)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s failed: %w", listenAddr, err)
	}

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return err
	}
	displayHost := host
	if displayHost == "" || displayHost == "0.0.0.0" || displayHost == "::" || strings.EqualFold(displayHost, "localhost") {
		displayHost = "127.0.0.1"
	}
	browserURL := fmt.Sprintf("http://%s/#token=%s", net.JoinHostPort(displayHost, port), ws.Token())

	fmt.Fprintln(stdout, "vw-prune WebUI 已启动。")
	fmt.Fprintln(stdout, "请在本机浏览器中打开以下 URL（包含会话令牌，请勿转发或截图分享）：")
	fmt.Fprintf(stdout, "  %s\n", browserURL)
	fmt.Fprintln(stdout, "首次启动默认登录密码为 admin，登录后必须立即修改；机密信息请在登录后于 WebUI 页面中填写（加密存入 SQLite 或 Windows 凭据管理器）。")
	fmt.Fprintln(stdout, "按 Ctrl+C 或在网页右上角点击「关闭服务」可停止服务并清空内存中的凭据。")

	httpSrv := &http.Server{
		Handler:           ws.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	go func() {
		<-srvCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	if openBrowser {
		go func() {
			// Listener is already bound; give Serve a brief moment to start accepting.
			time.Sleep(120 * time.Millisecond)
			if err := openInBrowser(browserURL); err != nil {
				// Never fail the running server just because auto-open failed; print URL if console exists.
				fmt.Fprintln(os.Stderr, "warning: could not open browser automatically; open the printed URL manually")
			}
		}()
	}

	serveErr := httpSrv.Serve(ln)
	cancelSrv()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	fmt.Fprintln(stdout, "WebUI 已停止。")
	return nil
}
