package config

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Config holds non-hardcoded environment configuration read from .env.
// Secret fields (ClientSecret) must never be logged or printed.
type Config struct {
	Host         string
	ClientID     string
	ClientSecret string
	Scope        string
	GrantType    string
	TargetName   string
}

// Load reads a .env file from disk and validates required fields.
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

	cfg := &Config{
		Host:         strings.TrimRight(strings.TrimSpace(kv["host"]), "/"),
		ClientID:     kv["client_id"],
		ClientSecret: kv["client_secret"],
		Scope:        kv["scope"],
		GrantType:    kv["grant_type"],
		TargetName:   kv["target_name"],
	}
	if cfg.Host == "" {
		return nil, fmt.Errorf("missing required env key: host")
	}
	if cfg.TargetName == "" {
		return nil, fmt.Errorf("missing required env key: target_name")
	}
	if cfg.GrantType == "" {
		cfg.GrantType = "client_credentials"
	}
	if cfg.Scope == "" {
		cfg.Scope = "api"
	}
	return cfg, nil
}
