package config

import (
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

	if _, err := ParseEnv(strings.NewReader("target_name=t\n")); err == nil {
		t.Fatal("missing host must fail")
	}
}
