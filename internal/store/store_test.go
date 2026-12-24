package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultAdminPasswordForcesChangeAndPersists(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	ok, mc, err := s.VerifyLoginPassword("admin")
	if err != nil || !ok || !mc {
		t.Fatalf("default admin must log in with mustChange=true, got ok=%v mc=%v err=%v", ok, mc, err)
	}
	// Weak or admin-like passwords rejected.
	if err := s.ChangeLoginPassword("admin", "admin"); err == nil {
		t.Fatal("admin -> admin must be rejected")
	}
	if err := s.ChangeLoginPassword("admin", "short"); err == nil {
		t.Fatal("short password must be rejected")
	}
	const newPw = "N3w-Login-Passw0rd!"
	if err := s.ChangeLoginPassword("wrong-old", newPw); err == nil {
		t.Fatal("wrong old password must fail")
	}
	if err := s.ChangeLoginPassword("admin", newPw); err != nil {
		t.Fatal(err)
	}
	ok, mc, err = s.VerifyLoginPassword(newPw)
	if err != nil || !ok || mc {
		t.Fatalf("new password must work without mustChange, got ok=%v mc=%v err=%v", ok, mc, err)
	}
	_ = s.Close()

	// Reopen: new password persists, admin no longer works.
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if ok, _, _ := s2.VerifyLoginPassword("admin"); ok {
		t.Fatal("admin must no longer work after change and reopen")
	}
	if ok, mc, err := s2.VerifyLoginPassword(newPw); err != nil || !ok || mc {
		t.Fatalf("persisted new password failed: %v", err)
	}

	// Verify plaintext password is nowhere in raw DB files.
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(newPw)) {
		t.Fatal("plaintext login password found in raw SQLite file!")
	}
}

func TestSecondaryPasswordLifecycle(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if has, _ := s.HasSecondaryPassword(); has {
		t.Fatal("fresh store should not have secondary password")
	}
	if _, err := s.VerifySecondaryPassword("anything"); err != ErrSecondaryPasswordNotSet {
		t.Fatalf("expected ErrSecondaryPasswordNotSet, got %v", err)
	}
	if err := s.SetSecondaryPassword("", "Sec0nd-Pass!"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.VerifySecondaryPassword("Sec0nd-Pass!"); err != nil || !ok {
		t.Fatalf("secondary password should verify: %v", err)
	}
	if ok, _ := s.VerifySecondaryPassword("wrong"); ok {
		t.Fatal("wrong secondary password verified!")
	}
	// Changing requires correct old secondary password.
	if err := s.SetSecondaryPassword("wrong", "Another-Pass2"); err == nil {
		t.Fatal("change with wrong old secondary must fail")
	}
	if err := s.SetSecondaryPassword("Sec0nd-Pass!", "Another-Pass2"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.VerifySecondaryPassword("Sec0nd-Pass!"); ok {
		t.Fatal("old secondary password should be invalid after rotation")
	}
}

func TestCredentialConfigEncryptedAtRestAndWindowsCredOmitsMaster(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "creds.db")
	key := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x99}, 32)

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const mp = "SuperSecret-Master-Password-123"
	const cs = "client-secret-abcdef-987654"
	cfg := &CredentialConfig{
		Host:           "https://vw.example.com",
		GrantType:      "client_credentials",
		Scope:          "api",
		ClientID:       "user.test-guid",
		Email:          "user@example.com",
		StorageMode:    StorageModeSQLite,
		MasterPassword: mp,
		ClientSecret:   cs,
	}
	if err := s.SaveCredentialConfig(cfg, key); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadCredentialConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	if got.MasterPassword != mp || got.ClientSecret != cs || got.Host != cfg.Host || got.Email != cfg.Email {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	// Wrong key must fail to decrypt and must not leak plaintext in error.
	_, err = s.LoadCredentialConfig(wrongKey)
	if err == nil || strings.Contains(err.Error(), mp) || strings.Contains(err.Error(), cs) {
		t.Fatalf("expected safe decryption error with wrong key, got %v", err)
	}
	// Raw DB must not contain plaintext master password or client secret.
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(mp)) || bytes.Contains(raw, []byte(cs)) {
		t.Fatal("plaintext secret found in SQLite database file!")
	}

	// Switch to windows_cred: master password is not stored in SQLite at all.
	cfg.StorageMode = StorageModeWindowsCred
	cfg.TargetName = "vw-prune-prod"
	cfg.MasterPassword = ""
	if err := s.SaveCredentialConfig(cfg, key); err != nil {
		t.Fatal(err)
	}
	got, err = s.LoadCredentialConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	if got.MasterPassword != "" || got.TargetName != "vw-prune-prod" || got.ClientSecret != cs {
		t.Fatalf("windows_cred load mismatch: %+v", got)
	}
}
