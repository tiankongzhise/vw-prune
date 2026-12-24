package config

import (
	"os"
	"strings"
	"testing"
)

func TestParseEnv(t *testing.T) {
	input := "\uFEFF# comment\nhost = \"https://vw.example.com/\"\nclient_id=abc\nclient_secret='s3cr3t'\nscope=api\ngrant_type=client_credentials\ntarget_name=vaultwarden\n"
	cfg, err := ParseEnv(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "https://vw.example.com" {
		t.Fatalf("host trailing slash not trimmed: %s", cfg.Host)
	}
	if cfg.ClientSecret != "s3cr3t" || cfg.ClientID != "abc" || cfg.TargetName != "vaultwarden" {
		t.Fatal("quoted env values parsed incorrectly")
	}
}

func TestParseEnvDefaultsAndErrorsDoNotLeakSecrets(t *testing.T) {
	cfg, err := ParseEnv(strings.NewReader("host=http://localhost:8080\ntarget_name=t\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GrantType != "client_credentials" || cfg.Scope != "api" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}

	_, err = ParseEnv(strings.NewReader("client_secret=super_secret_value_without_equals_line\nbadline\n"))
	if err == nil {
		t.Fatal("expected syntax error")
	}
	if strings.Contains(err.Error(), "super_secret_value_without_equals_line") {
		t.Fatalf("env value leaked in error: %v", err)
	}

	// host and target_name are now optional in .env (can be entered in WebUI instead).
	if _, err := ParseEnv(strings.NewReader("target_name=t\n")); err != nil {
		t.Fatalf("host should be optional in .env now, got %v", err)
	}
}

func TestEnsureEncKeyGeneratesPersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/sub/.env"
	k1, generated, err := EnsureEncKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !generated {
		t.Fatal("first EnsureEncKey must report generated=true")
	}
	if len(k1) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(k1))
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "VW_PRUNE_ENC_KEY=") {
		t.Fatal(".env missing VW_PRUNE_ENC_KEY")
	}
	// Reload from file: same key, and writing other settings preserves it.
	k2, generated2, err := EnsureEncKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if generated2 {
		t.Fatal("second EnsureEncKey must not regenerate existing key")
	}
	if string(k1) != string(k2) {
		t.Fatal("EnsureEncKey did not reload persisted key")
	}
	cfg, err := Load(p)
	if err != nil || string(cfg.EncKey) != string(k1) {
		t.Fatalf("Load EncKey mismatch: %v", err)
	}
}

func TestRemoveEnvKeysRemovesLegacySecretsOnly(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/.env"
	orig := "# comment mentioning client_secret=do-not-touch\n" +
		"host=https://vault.example.com\n" +
		"client_secret=super-secret-value\n" +
		"export target_name=legacy-target\n" +
		"VW_PRUNE_ENC_KEY=" + strings.Repeat("ab", 32) + "\n" +
		"scope=api\n"
	if err := os.WriteFile(p, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveEnvKeys(p, LegacySecretEnvKeys...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(removed, ",") != "client_secret,target_name" {
		t.Fatalf("unexpected removed keys: %v", removed)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, forbidden := range []string{"client_secret=super-secret-value", "target_name=legacy-target"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf(".env still contains %q", forbidden)
		}
	}
	for _, keep := range []string{"# comment mentioning client_secret=do-not-touch", "host=https://vault.example.com", "VW_PRUNE_ENC_KEY=" + strings.Repeat("ab", 32), "scope=api"} {
		if !strings.Contains(got, keep) {
			t.Fatalf(".env lost expected line %q; content=%q", keep, got)
		}
	}
	cfg, err := Load(p)
	if err != nil || len(cfg.EncKey) != 32 || cfg.ClientSecret != "" || cfg.TargetName != "" {
		t.Fatalf("reload after cleanup mismatch: cfg=%+v err=%v", cfg, err)
	}
	// Second run is a no-op.
	removed2, err := RemoveEnvKeys(p, LegacySecretEnvKeys...)
	if err != nil || len(removed2) != 0 {
		t.Fatalf("second cleanup should be no-op: removed=%v err=%v", removed2, err)
	}
}
