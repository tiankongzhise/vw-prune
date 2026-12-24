package config

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EncKeyEnvName is the canonical .env key holding the local secret-encryption key.
const EncKeyEnvName = "VW_PRUNE_ENC_KEY"

// Config holds environment configuration read from .env.
// In the WebUI-centric mode, .env primarily provides EncKey (plus optional
// legacy OAuth fallback values); host/client_id/target_name are no longer
// mandatory in .env because secrets can be entered in the WebUI and stored
// encrypted in SQLite or in Windows Credential Manager.
// Secret fields must never be logged or printed.
type Config struct {
	Host         string
	ClientID     string
	ClientSecret string
	Scope        string
	GrantType    string
	TargetName   string
	EncKey       []byte // 32-byte AES-256 key derived from VW_PRUNE_ENC_KEY (nil if unset)
}

// Load reads a .env file from disk. Legacy fields are optional; if VW_PRUNE_ENC_KEY
// is present it is decoded into EncKey.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open env file failed: %w", err)
	}
	defer f.Close()
	return ParseEnv(f)
}

// ParseEnv parses KEY=VALUE lines from r. Values are never echoed in errors.
func ParseEnv(r io.Reader) (*Config, error) {
	kv, err := parseKVM(r)
	if err != nil {
		return nil, err
	}

	encKey, err := decodeEncKey(rawEncKey(kv))
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Host:         strings.TrimRight(strings.TrimSpace(kv["host"]), "/"),
		ClientID:     kv["client_id"],
		ClientSecret: kv["client_secret"],
		Scope:        kv["scope"],
		GrantType:    kv["grant_type"],
		TargetName:   kv["target_name"],
		EncKey:       encKey,
	}
	if cfg.GrantType == "" {
		cfg.GrantType = "client_credentials"
	}
	if cfg.Scope == "" {
		cfg.Scope = "api"
	}
	return cfg, nil
}

func parseKVM(r io.Reader) (map[string]string, error) {
	kv := make(map[string]string)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid env syntax at line %d: expected KEY=VALUE", lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 {
			if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
				v = v[1 : len(v)-1]
			}
		}
		kv[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read env failed: %w", err)
	}
	return kv, nil
}

func rawEncKey(kv map[string]string) string {
	for _, name := range []string{EncKeyEnvName, "vw_prune_enc_key", "enc_key"} {
		if v := strings.TrimSpace(kv[name]); v != "" {
			return v
		}
	}
	return ""
}

// decodeEncKey accepts a 64-char hex string, base64 encoding of 32 bytes, or an
// arbitrary non-empty passphrase (hashed with SHA-256 domain separation). Empty
// input returns (nil, nil) so callers can auto-provision via EnsureEncKey.
func decodeEncKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	sum := sha256.Sum256([]byte("vw-prune/local-enc-key/v1\x00" + raw))
	out := make([]byte, 32)
	copy(out, sum[:])
	clear(sum[:])
	return out, nil
}

// EnsureEncKey loads the encryption key from envPath, or generates a fresh
// random 32-byte key and persists it into envPath as VW_PRUNE_ENC_KEY if missing.
// Existing lines and comments in .env are preserved. Never logs the key.
// generated reports whether a new key was written to .env.
func EnsureEncKey(envPath string) (key []byte, generated bool, err error) {
	data, err := os.ReadFile(envPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("read env file failed: %w", err)
	}
	cfg, perr := ParseEnv(bytes.NewReader(data))
	if perr != nil {
		return nil, false, perr
	}
	if len(cfg.EncKey) == 32 {
		k := make([]byte, 32)
		copy(k, cfg.EncKey)
		return k, false, nil
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, false, fmt.Errorf("generate encryption key failed: %w", err)
	}
	hexKey := hex.EncodeToString(raw)
	clear(raw)
	defer clear([]byte(hexKey))

	updated := upsertEnvLine(string(data), EncKeyEnvName, hexKey)
	dir := filepath.Dir(envPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, false, fmt.Errorf("create env directory failed: %w", err)
		}
	}
	tmp := envPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(updated), 0o600); err != nil {
		return nil, false, fmt.Errorf("write env file failed: %w", err)
	}
	if err := os.Rename(tmp, envPath); err != nil {
		_ = os.Remove(tmp)
		return nil, false, fmt.Errorf("replace env file failed: %w", err)
	}
	k, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, false, fmt.Errorf("decode generated key failed: %w", err)
	}
	return k, true, nil
}

func upsertEnvLine(content, key, value string) string {
	lines := strings.Split(content, "\n")
	found := false
	newLine := key + "=" + value
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		k, _, ok := strings.Cut(trimmed, "=")
		if ok && strings.TrimSpace(k) == key {
			lines[i] = newLine
			found = true
		}
	}
	out := strings.Join(lines, "\n")
	if !found {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "# Local AES-256 key used to encrypt WebUI secrets in SQLite\n" + newLine + "\n"
	}
	return out
}

// LegacySecretEnvKeys are legacy plaintext secret keys that may still exist in
// .env as fallback configuration. Once secrets are saved in WebUI/SQLite, they
// can be removed from .env so no plaintext secret remains on disk.
var LegacySecretEnvKeys = []string{"client_secret", "target_name"}

// RemoveEnvKeys deletes every line whose KEY matches any of keys
// (case-insensitive) from envPath. Comments, blank lines, VW_PRUNE_ENC_KEY and
// all unrelated keys are preserved. Returns the unique removed key names in
// file order. Values are never returned or logged.
func RemoveEnvKeys(envPath string, keys ...string) ([]string, error) {
	data, err := os.ReadFile(envPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read env file failed: %w", err)
	}
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			want[k] = true
		}
	}
	if len(want) == 0 {
		return nil, nil
	}

	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	seen := make(map[string]bool)
	var removed []string
	for _, raw := range lines {
		trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
		probe := strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		k, _, ok := strings.Cut(probe, "=")
		if ok && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			key := strings.ToLower(strings.TrimSpace(k))
			if want[key] {
				if !seen[key] {
					seen[key] = true
					removed = append(removed, key)
				}
				continue
			}
		}
		kept = append(kept, raw)
	}
	if len(removed) == 0 {
		return nil, nil
	}

	out := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if out != "" {
		out += "\n"
	}
	dir := filepath.Dir(envPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create env directory failed: %w", err)
		}
	}
	tmp := envPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
		return nil, fmt.Errorf("write env file failed: %w", err)
	}
	if err := os.Rename(tmp, envPath); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("replace env file failed: %w", err)
	}
	return removed, nil
}
