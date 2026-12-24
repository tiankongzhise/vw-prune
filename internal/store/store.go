package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (CGO_ENABLED=0 compatible)
)

const (
	// DefaultLoginPassword is the initial password on first startup. Logging in
	// with it always forces an immediate password change.
	DefaultLoginPassword = "admin"

	StorageModeSQLite      = "sqlite"
	StorageModeWindowsCred = "windows_cred"

	metaLoginPassHash      = "login_pass_hash"
	metaMustChangePassword = "must_change_password"
	metaSecondaryPassHash  = "secondary_pass_hash"

	aadMasterPassword = "vw-prune:sqlite:master_password:v1"
	aadClientSecret   = "vw-prune:sqlite:client_secret:v1"
)

// ErrSecondaryPasswordNotSet is returned when delete confirmation is attempted
// before a secondary password has been configured.
var ErrSecondaryPasswordNotSet = errors.New("secondary password is not set; configure it in WebUI before deleting")

// CredentialConfig holds connection settings and secrets.
// MasterPassword and ClientSecret are plaintext in memory only and are NEVER
// serialized directly to SQLite — they are encrypted with the .env AES-256 key
// or stored in Windows Credential Manager (master password only).
type CredentialConfig struct {
	Host           string
	GrantType      string
	Scope          string
	ClientID       string
	TargetName     string
	Email          string
	StorageMode    string
	MasterPassword string
	ClientSecret   string
}

// Store wraps the local SQLite database holding password hashes, security flags
// and encrypted Vaultwarden secrets.
type Store struct {
	db         *sql.DB
	iterations int // PBKDF2 iterations for newly written hashes (600k by default)
}

// Open opens (or creates) a SQLite database at path and initializes the schema
// plus the default "admin" login password if this is a fresh database.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("sqlite database path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path failed: %w", err)
	}
	if dir := filepath.Dir(abs); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory failed: %w", err)
		}
	}
	slash := filepath.ToSlash(abs)
	escPath := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slash)
	var fileURI string
	if filepath.VolumeName(abs) != "" {
		// Windows drive path, e.g. C:/dir/db.sqlite -> file:///C:/dir/db.sqlite
		fileURI = "file:///" + escPath
	} else {
		// POSIX absolute path already begins with '/'.
		fileURI = "file://" + escPath
	}
	dsn := fileURI + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite failed: %w", err)
	}
	// Single writer connection avoids SQLITE_BUSY contention in this single-user tool.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite failed: %w", err)
	}

	s := &Store{db: db, iterations: defaultPBKDF2Iterations}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Restrict database file permissions to current user where supported.
	_ = os.Chmod(abs, 0o600)
	return s, nil
}

// Close closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS app_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS credentials_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			host TEXT NOT NULL DEFAULT '',
			grant_type TEXT NOT NULL DEFAULT 'client_credentials',
			scope TEXT NOT NULL DEFAULT 'api',
			client_id TEXT NOT NULL DEFAULT '',
			target_name TEXT NOT NULL DEFAULT '',
			email TEXT NOT NULL DEFAULT '',
			storage_mode TEXT NOT NULL DEFAULT 'sqlite',
			master_password_enc TEXT NOT NULL DEFAULT '',
			client_secret_enc TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate sqlite schema failed: %w", err)
		}
	}

	var exists string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_meta WHERE key = ?`, metaLoginPassHash).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		h, herr := hashPassword(DefaultLoginPassword, s.iterations)
		if herr != nil {
			return herr
		}
		tx, txErr := s.db.BeginTx(ctx, nil)
		if txErr != nil {
			return txErr
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_meta(key, value) VALUES(?, ?)`, metaLoginPassHash, h); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_meta(key, value) VALUES(?, '1')`, metaMustChangePassword); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

func (s *Store) getMeta(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (s *Store) setMetaTx(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO app_meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// VerifyLoginPassword checks the WebUI login password. Even if the database flag
// was cleared, a password equal to "admin" always reports mustChange=true.
func (s *Store) VerifyLoginPassword(password string) (ok bool, mustChange bool, err error) {
	ctx := context.Background()
	h, found, err := s.getMeta(ctx, metaLoginPassHash)
	if err != nil || !found {
		return false, false, err
	}
	ok = verifyPasswordHash(h, password)
	if !ok {
		return false, false, nil
	}
	mc := false
	if v, found, gErr := s.getMeta(ctx, metaMustChangePassword); gErr == nil && found && v == "1" {
		mc = true
	}
	// Defense in depth: the default password itself always triggers forced change.
	if subtle.ConstantTimeCompare([]byte(password), []byte(DefaultLoginPassword)) == 1 {
		if !mc {
			if _, err := s.db.ExecContext(ctx, `INSERT INTO app_meta(key, value) VALUES(?, '1')
				ON CONFLICT(key) DO UPDATE SET value = '1'`, metaMustChangePassword); err != nil {
				return false, false, err
			}
		}
		mc = true
	}
	return true, mc, nil
}

// ChangeLoginPassword verifies oldPassword, validates strength and persists a
// new salted PBKDF2-SHA256 hash with must_change_password cleared.
func (s *Store) ChangeLoginPassword(oldPassword, newPassword string) error {
	ok, _, err := s.VerifyLoginPassword(oldPassword)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("当前登录密码错误")
	}
	if err := validateNewSecretPassword(newPassword, "登录密码"); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(newPassword), []byte(oldPassword)) == 1 {
		return errors.New("新密码不能与当前密码相同")
	}
	h, err := hashPassword(newPassword, s.iterations)
	if err != nil {
		return err
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.setMetaTx(ctx, tx, metaLoginPassHash, h); err != nil {
		return err
	}
	if err := s.setMetaTx(ctx, tx, metaMustChangePassword, "0"); err != nil {
		return err
	}
	return tx.Commit()
}

// HasSecondaryPassword reports whether a secondary (delete-confirmation)
// password has been configured.
func (s *Store) HasSecondaryPassword() (bool, error) {
	_, found, err := s.getMeta(context.Background(), metaSecondaryPassHash)
	return found, err
}

// SetSecondaryPassword sets or rotates the secondary password. If one is already
// configured, oldSecondary must match.
func (s *Store) SetSecondaryPassword(oldSecondary, newSecondary string) error {
	ctx := context.Background()
	existing, found, err := s.getMeta(ctx, metaSecondaryPassHash)
	if err != nil {
		return err
	}
	if found && !verifyPasswordHash(existing, oldSecondary) {
		return errors.New("当前二级密码错误")
	}
	if err := validateNewSecretPassword(newSecondary, "二级密码"); err != nil {
		return err
	}
	h, err := hashPassword(newSecondary, s.iterations)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.setMetaTx(ctx, tx, metaSecondaryPassHash, h); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifySecondaryPassword checks the supplied secondary password. Returns
// ErrSecondaryPasswordNotSet if none has been configured yet.
func (s *Store) VerifySecondaryPassword(password string) (bool, error) {
	h, found, err := s.getMeta(context.Background(), metaSecondaryPassHash)
	if err != nil {
		return false, err
	}
	if !found {
		return false, ErrSecondaryPasswordNotSet
	}
	if password == "" {
		return false, nil
	}
	return verifyPasswordHash(h, password), nil
}

func validateNewSecretPassword(pw, label string) error {
	n := utf8.RuneCountInString(pw)
	if n < 8 || n > 256 {
		return fmt.Errorf("%s长度须为 8~256 个字符", label)
	}
	if strings.EqualFold(strings.TrimSpace(pw), DefaultLoginPassword) {
		return fmt.Errorf("%s不能仍为默认弱密码 admin", label)
	}
	if strings.TrimSpace(pw) == "" {
		return fmt.Errorf("%s不能全为空白字符", label)
	}
	return nil
}

// HasCredentialConfig reports whether WebUI secrets have been saved into SQLite.
func (s *Store) HasCredentialConfig() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM credentials_config WHERE id = 1`).Scan(&n)
	return n > 0, err
}

// SaveCredentialConfig persists non-secret settings and AES-256-GCM-encrypted
// secrets into SQLite. When StorageMode is windows_cred, MasterPassword is NOT
// written to SQLite at all (it lives only in Windows Credential Manager).
func (s *Store) SaveCredentialConfig(cfg *CredentialConfig, encKey []byte) error {
	if cfg == nil {
		return errors.New("credential config is nil")
	}
	if cfg.StorageMode != StorageModeSQLite && cfg.StorageMode != StorageModeWindowsCred {
		return errors.New("storage_mode must be 'sqlite' or 'windows_cred'")
	}
	masterEnc := ""
	if cfg.StorageMode == StorageModeSQLite {
		if cfg.MasterPassword == "" {
			return errors.New("SQLite 加密存储模式下主密码不能为空")
		}
		enc, err := encryptGCM(encKey, []byte(cfg.MasterPassword), aadMasterPassword)
		if err != nil {
			return err
		}
		masterEnc = enc
	}
	clientEnc := ""
	if cfg.ClientSecret != "" {
		enc, err := encryptGCM(encKey, []byte(cfg.ClientSecret), aadClientSecret)
		if err != nil {
			return err
		}
		clientEnc = enc
	}
	gt := cfg.GrantType
	if gt == "" {
		gt = "client_credentials"
	}
	scope := cfg.Scope
	if scope == "" {
		scope = "api"
	}
	_, err := s.db.Exec(`INSERT INTO credentials_config
		(id, host, grant_type, scope, client_id, target_name, email, storage_mode, master_password_enc, client_secret_enc, updated_at)
		VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			host=excluded.host, grant_type=excluded.grant_type, scope=excluded.scope,
			client_id=excluded.client_id, target_name=excluded.target_name, email=excluded.email,
			storage_mode=excluded.storage_mode, master_password_enc=excluded.master_password_enc,
			client_secret_enc=excluded.client_secret_enc, updated_at=excluded.updated_at`,
		strings.TrimRight(strings.TrimSpace(cfg.Host), "/"), gt, scope, cfg.ClientID,
		strings.TrimSpace(cfg.TargetName), strings.TrimSpace(cfg.Email), cfg.StorageMode,
		masterEnc, clientEnc, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("save encrypted credential config failed: %w", err)
	}
	return nil
}

// LoadCredentialConfig loads settings and decrypts secret fields with encKey.
// Returns (nil, nil) if no configuration has been saved yet. For
// storage_mode='windows_cred', MasterPassword is returned empty and must be
// loaded from Windows Credential Manager via TargetName by the caller.
func (s *Store) LoadCredentialConfig(encKey []byte) (*CredentialConfig, error) {
	row := s.db.QueryRow(`SELECT host, grant_type, scope, client_id, target_name, email,
		storage_mode, master_password_enc, client_secret_enc FROM credentials_config WHERE id = 1`)
	var cfg CredentialConfig
	var masterEnc, clientEnc string
	err := row.Scan(&cfg.Host, &cfg.GrantType, &cfg.Scope, &cfg.ClientID, &cfg.TargetName,
		&cfg.Email, &cfg.StorageMode, &masterEnc, &clientEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if masterEnc != "" {
		b, err := decryptGCM(encKey, masterEnc, aadMasterPassword)
		if err != nil {
			return nil, err
		}
		cfg.MasterPassword = string(b)
		clear(b)
	}
	if clientEnc != "" {
		b, err := decryptGCM(encKey, clientEnc, aadClientSecret)
		if err != nil {
			return nil, err
		}
		cfg.ClientSecret = string(b)
		clear(b)
	}
	return &cfg, nil
}
