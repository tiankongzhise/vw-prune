package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/config"
	"github.com/tiankongzhise/vw-prune/internal/store"
	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
	"github.com/tiankongzhise/vw-prune/internal/webui"
)

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func writeFakeEnv(t *testing.T, fv *testutil.FakeVault) string {
	t.Helper()
	dir := t.TempDir()
	p := dir + "/test.env"
	content := fmt.Sprintf("host=%s\ntarget_name=fake-target\nclient_id=%s\nclient_secret=%s\n", fv.Server.URL, fv.ClientID, fv.ClientSecret)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const testSecondaryPassword = "test-secondary-pass"

func newFakeSession(envPath string, fv *testutil.FakeVault) *vaultSession {
	return &vaultSession{
		envPath: envPath,
		dbPath:  filepath.Join(filepath.Dir(envPath), "test.db"),
		readCred: func(target string) (string, []byte, error) {
			// Fresh slice per call so session cleanup never mutates test fixtures.
			return fv.Email, []byte(fv.Password), nil
		},
		verifySecondary: func(pw string) error {
			if pw == testSecondaryPassword {
				return nil
			}
			return errors.New("二级密码错误，未执行删除")
		},
	}
}

func TestCLIDryRunDefaultAndExplicitConfirm(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	f1, f2 := "f1", "f2"
	_ = fv.AddFolder(f1, "work")
	_ = fv.AddFolder(f2, "workshop")
	_ = fv.AddCipher("c1", &f1, nil, "should-match", false)
	_ = fv.AddCipher("c2", &f2, nil, "must-not-match", false)

	envPath := writeFakeEnv(t, fv)
	ctx := context.Background()

	// 1. Default dry-run: prints matches, zero writes, no secondary password needed.
	session := newFakeSession(envPath, fv)
	defer session.close()
	var out bytes.Buffer
	opts := vault.MatchOptions{Target: "work", Mode: "prefix"}
	if err := runCLI(ctx, session, opts, false, false, true, "", &out, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "should-match") || strings.Contains(out.String(), "must-not-match") {
		t.Fatalf("dry-run output mismatch:\n%s", out.String())
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("default dry-run must not issue upstream write requests")
	}

	// 2. Interactive --dry-run=false with non-YES input: cancels with zero writes.
	session2 := newFakeSession(envPath, fv)
	defer session2.close()
	out.Reset()
	if err := runCLI(ctx, session2, opts, false, false, false, testSecondaryPassword, &out, strings.NewReader("yes\n")); err != nil {
		t.Fatal(err)
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("lowercase 'yes' must NOT confirm deletion")
	}

	// 3. Interactive with exact YES + correct secondary password: executes soft delete on matched folder only.
	session3 := newFakeSession(envPath, fv)
	defer session3.close()
	out.Reset()
	if err := runCLI(ctx, session3, opts, false, false, false, testSecondaryPassword, &out, strings.NewReader("YES\n")); err != nil {
		t.Fatal(err)
	}
	attempts := fv.WriteAttempts()
	if len(attempts) != 2 || attempts[0].Path != "/api/ciphers/delete" {
		t.Fatalf("expected soft delete + folder delete after YES, got %+v", attempts)
	}
	for _, a := range attempts {
		for _, id := range a.IDs {
			if id == "c2" || id == "f2" {
				t.Fatalf("workshop item/folder must not be deleted: %+v", a)
			}
		}
	}
}

func TestCLIRequiresSecondaryPassword(t *testing.T) {
	t.Setenv("VW_PRUNE_SECONDARY_PASSWORD", "")
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	f1 := "f1"
	_ = fv.AddFolder(f1, "work")
	_ = fv.AddCipher("c1", &f1, nil, "item", false)

	envPath := writeFakeEnv(t, fv)
	opts := vault.MatchOptions{Target: "work", Mode: "prefix"}
	ctx := context.Background()

	// --confirm without secondary password prompts; empty input cancels.
	var out bytes.Buffer
	s1 := newFakeSession(envPath, fv)
	defer s1.close()
	if err := runCLI(ctx, s1, opts, false, true, true, "", &out, strings.NewReader("\n")); err != nil {
		t.Fatal(err)
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("empty secondary password must cancel deletion")
	}

	// Wrong secondary password returns error and performs zero writes.
	out.Reset()
	s2 := newFakeSession(envPath, fv)
	defer s2.close()
	if err := runCLI(ctx, s2, opts, false, true, true, "wrong-secondary", &out, strings.NewReader("")); err == nil {
		t.Fatal("wrong secondary password must fail deletion")
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("wrong secondary password must not write")
	}

	// Interactive YES followed by correct secondary password on stdin executes.
	out.Reset()
	s3 := newFakeSession(envPath, fv)
	defer s3.close()
	if err := runCLI(ctx, s3, opts, false, false, false, "", &out, strings.NewReader("YES\n"+testSecondaryPassword+"\n")); err != nil {
		t.Fatal(err)
	}
	if len(fv.WriteAttempts()) != 2 {
		t.Fatalf("expected 2 writes after YES + secondary password, got %+v", fv.WriteAttempts())
	}
}

func TestCLIHardDeleteWithConfirmFlag(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	f1 := "f1"
	_ = fv.AddFolder(f1, "temp")
	_ = fv.AddCipher("c1", &f1, nil, "x", false)

	envPath := writeFakeEnv(t, fv)
	session := newFakeSession(envPath, fv)
	defer session.close()
	var out bytes.Buffer
	// dryRun=true but explicit confirm=true overrides dry-run per spec (--confirm trigger).
	if err := runCLI(context.Background(), session, vault.MatchOptions{Target: "temp", Mode: "prefix"}, true, true, true, testSecondaryPassword, &out, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	attempts := fv.WriteAttempts()
	if len(attempts) != 2 || attempts[0].Path != "/api/ciphers" || attempts[0].Method != http.MethodDelete {
		t.Fatalf("expected hard DELETE /api/ciphers, got %+v", attempts)
	}
}

func TestRunFlagValidationAndWebLoopbackLifecycle(t *testing.T) {
	ctx := context.Background()
	if err := run(ctx, []string{}, io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("CLI without target must fail")
	}
	if err := run(ctx, []string{"--target", "a", "--regex", "b"}, io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("target and regex together must fail")
	}
	// Non-loopback bind must be refused without --allow-remote-web.
	if err := run(ctx, []string{"--web", "--listen", "0.0.0.0:0"}, io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("binding 0.0.0.0 without --allow-remote-web must fail")
	}

	// Start WebUI on loopback random port, verify URL token fragment & static page, then cancel.
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	dbPath := filepath.Join(dir, "vw-prune.db")
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	buf := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		done <- runWeb(runCtx, "127.0.0.1:0", false, false, envPath, dbPath, buf)
	}()

	var urlStr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := buf.String()
		for _, line := range strings.Split(s, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "http://127.0.0.1:") && strings.Contains(trimmed, "#token=") {
				urlStr = trimmed
				break
			}
		}
		if urlStr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if urlStr == "" {
		cancel()
		t.Fatal("WebUI did not print browser URL with token fragment")
	}
	// First startup auto-generated VW_PRUNE_ENC_KEY into .env and created SQLite DB.
	cfg, err := config.Load(envPath)
	if err != nil || len(cfg.EncKey) != 32 {
		cancel()
		t.Fatalf("expected auto-generated VW_PRUNE_ENC_KEY in .env: %v", err)
	}
	if _, err := os.Stat(dbPath); err != nil {
		cancel()
		t.Fatalf("expected SQLite db file to exist: %v", err)
	}
	baseURL := strings.Split(urlStr, "#")[0]
	resp, err := http.Get(baseURL)
	if err != nil {
		cancel()
		t.Fatalf("GET local WebUI root failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("WebUI root returned %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runWeb returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runWeb did not shut down promptly after context cancellation")
	}
}

func TestWebUIShutdownEndpointStopsServer(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	dbPath := filepath.Join(dir, "vw-prune.db")
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	buf := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		done <- runWeb(runCtx, "127.0.0.1:0", false, false, envPath, dbPath, buf)
	}()

	var urlStr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(buf.String(), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "http://127.0.0.1:") && strings.Contains(trimmed, "#token=") {
				urlStr = trimmed
				break
			}
		}
		if urlStr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if urlStr == "" {
		cancel()
		t.Fatal("WebUI did not print browser URL")
	}
	parts := strings.SplitN(urlStr, "#token=", 2)
	if len(parts) != 2 {
		cancel()
		t.Fatal("URL missing token fragment")
	}
	baseURL := strings.TrimRight(parts[0], "/")
	tok := parts[1]

	// Shutdown without login session must be rejected now.
	reqNoAuth, _ := http.NewRequest(http.MethodPost, baseURL+"/api/web/shutdown", strings.NewReader("{}"))
	reqNoAuth.Header.Set("Content-Type", "application/json")
	reqNoAuth.Header.Set("X-VW-Token", tok)
	reqNoAuth.Header.Set("Origin", baseURL)
	respNoAuth, err := http.DefaultClient.Do(reqNoAuth)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("shutdown without login expected 401, got %d", respNoAuth.StatusCode)
	}

	// Login with default admin password (first startup) to get an auth session.
	loginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/web/login", strings.NewReader(`{"password":"admin"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-VW-Token", tok)
	loginReq.Header.Set("Origin", baseURL)
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var lr webui.LoginResponse
	_ = json.NewDecoder(loginResp.Body).Decode(&lr)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || lr.AuthToken == "" || !lr.MustChangePassword {
		cancel()
		t.Fatalf("default admin login expected 200 + mustChangePassword, got %d %+v", loginResp.StatusCode, lr)
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/web/shutdown", strings.NewReader("{}"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VW-Token", tok)
	req.Header.Set("X-Auth-Token", lr.AuthToken)
	req.Header.Set("Origin", baseURL)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("POST /api/web/shutdown failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("shutdown endpoint returned HTTP %d", resp.StatusCode)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runWeb returned error after HTTP shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runWeb did not stop promptly after POST /api/web/shutdown")
	}

	// Confirm the HTTP listener is no longer serving.
	if _, err := http.Get(baseURL); err == nil {
		t.Fatal("WebUI listener still reachable after shutdown")
	}
}

func TestCLIListFoldersReadOnly(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	f1, f2 := "f1", "f2"
	_ = fv.AddFolder(f1, "work")
	_ = fv.AddFolder(f2, "work/子项目")
	_ = fv.AddCipher("c1", &f1, nil, "alpha", false)
	_ = fv.AddCipher("c2", &f2, nil, "beta", false)
	_ = fv.AddCipher("c3", &f2, nil, "trashed", true)

	envPath := writeFakeEnv(t, fv)
	session := newFakeSession(envPath, fv)
	defer session.close()
	var out bytes.Buffer
	if err := runListFolders(context.Background(), session, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "work/子项目") || !strings.Contains(got, "work") {
		t.Fatalf("folder names missing in list-folders output:/n%s", got)
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("--list-folders must never issue upstream write requests")
	}

	// Flag combination guards.
	ctx := context.Background()
	if err := run(ctx, []string{"--list-folders", "--target", "work"}, io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("--list-folders with --target must fail")
	}
	if err := run(ctx, []string{"--web", "--list-folders"}, io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("--web with --list-folders must fail")
	}
}

func TestVaultSessionSecretsStorageModes(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	fID := "f1"
	_ = fv.AddFolder(fID, "work")
	_ = fv.AddCipher("c1", &fID, nil, "item-1", false)

	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	dbPath := filepath.Join(dir, "vw-prune.db")

	credMu := sync.Mutex{}
	credStore := map[string]struct {
		user   string
		secret string
	}{}
	writeCalls := 0
	readCred := func(target string) (string, []byte, error) {
		credMu.Lock()
		defer credMu.Unlock()
		c, ok := credStore[target]
		if !ok {
			return "", nil, errors.New("credential not found")
		}
		return c.user, []byte(c.secret), nil
	}
	writeCred := func(target, username string, secret []byte) error {
		credMu.Lock()
		defer credMu.Unlock()
		writeCalls++
		credStore[target] = struct {
			user   string
			secret string
		}{user: username, secret: string(secret)}
		return nil
	}

	session := &vaultSession{envPath: envPath, dbPath: dbPath, readCred: readCred, writeCred: writeCred}
	defer session.close()
	ctx := context.Background()

	// 1. Save secrets in SQLite encrypted mode (auto-creates .env key on first save).
	view, err := session.SaveSecrets(ctx, webui.SecretsInput{
		Host: fv.Server.URL, GrantType: "client_credentials", Scope: "api",
		ClientID: fv.ClientID, ClientSecret: fv.ClientSecret, Email: fv.Email,
		MasterPassword: fv.Password, StorageMode: store.StorageModeSQLite,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !view.HasClientSecret || !view.HasMasterPassword || view.StorageMode != store.StorageModeSQLite {
		t.Fatalf("unexpected secrets view: %+v", view)
	}
	cfg, err := config.Load(envPath)
	if err != nil || len(cfg.EncKey) != 32 {
		t.Fatalf("expected auto-generated .env key: %v", err)
	}
	// Raw SQLite file must not contain plaintext master password or client_secret.
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{fv.Password, fv.ClientSecret} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("plaintext secret found in raw SQLite database file")
		}
	}
	// Session can sync & decrypt against the fake vault using stored secrets.
	dv, err := session.syncFresh(ctx)
	if err != nil {
		t.Fatalf("syncFresh with SQLite-encrypted secrets failed: %v", err)
	}
	plan, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "work", Mode: "prefix"})
	if err != nil || len(plan.Ciphers) != 1 {
		t.Fatalf("unexpected plan: %+v err=%v", plan, err)
	}
	// GET secrets view never returns secret values.
	gotView, err := session.GetSecrets(ctx)
	if err != nil || gotView.Host != fv.Server.URL || !gotView.HasClientSecret || !gotView.HasMasterPassword {
		t.Fatalf("GetSecrets mismatch: %+v err=%v", gotView, err)
	}

	// 1b. Fresh session (simulating restart) must reload and decrypt both secrets
	// from SQLite in sqlite mode, and status must report credentials ready.
	sessionSQLite := &vaultSession{envPath: envPath, dbPath: dbPath, readCred: readCred, writeCred: writeCred}
	defer sessionSQLite.close()
	if err := sessionSQLite.ensureSecretsLoaded(); err != nil {
		t.Fatalf("reload sqlite secrets failed: %v", err)
	}
	if sessionSQLite.secrets.MasterPassword != fv.Password || sessionSQLite.secrets.ClientSecret != fv.ClientSecret {
		t.Fatal("resolved sqlite secrets mismatch after reload")
	}
	if st := sessionSQLite.status(ctx); !st.CredentialFound {
		t.Fatalf("status should report credentials ready after sqlite reload: %+v", st)
	}

	// 2. windows_cred mode requires explicit TargetName.
	if _, err := session.SaveSecrets(ctx, webui.SecretsInput{
		Host: fv.Server.URL, ClientID: fv.ClientID, Email: fv.Email,
		MasterPassword: fv.Password, StorageMode: store.StorageModeWindowsCred, TargetName: "",
	}); err == nil {
		t.Fatal("windows_cred without TargetName must fail")
	}

	// 3. Save master password into (fake) Windows Credential Manager with explicit TargetName.
	if _, err := session.SaveSecrets(ctx, webui.SecretsInput{
		Host: fv.Server.URL, GrantType: "client_credentials", Scope: "api",
		ClientID: fv.ClientID, ClientSecret: "", Email: fv.Email,
		MasterPassword: fv.Password, StorageMode: store.StorageModeWindowsCred, TargetName: "vw-prune-test",
	}); err != nil {
		t.Fatal(err)
	}
	credMu.Lock()
	if writeCalls != 1 || credStore["vw-prune-test"].secret != fv.Password || credStore["vw-prune-test"].user != fv.Email {
		credMu.Unlock()
		t.Fatalf("Windows credential write mismatch: calls=%d store=%+v", writeCalls, credStore)
	}
	credMu.Unlock()

	// SQLite must NOT hold the master password in windows_cred mode, but must keep client_secret.
	row, err := session.st.LoadCredentialConfig(cfg.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	if row == nil || row.MasterPassword != "" || row.ClientSecret != fv.ClientSecret || row.TargetName != "vw-prune-test" {
		t.Fatalf("unexpected SQLite row in windows_cred mode: %+v", row)
	}

	// 4. Fresh session (simulating restart): resolves master password from Windows cred,
	// client_secret from SQLite.
	credMu.Lock()
	credStore["vw-prune-test"] = struct {
		user   string
		secret string
	}{user: fv.Email, secret: fv.Password}
	credMu.Unlock()
	session2 := &vaultSession{envPath: envPath, dbPath: dbPath, readCred: readCred, writeCred: writeCred}
	defer session2.close()
	if err := session2.ensureSecretsLoaded(); err != nil {
		t.Fatalf("reload windows_cred secrets failed: %v", err)
	}
	if session2.secrets.MasterPassword != fv.Password || session2.secrets.ClientSecret != fv.ClientSecret ||
		session2.secrets.Email != fv.Email || session2.secrets.TargetName != "vw-prune-test" {
		t.Fatalf("resolved windows_cred secrets mismatch: %+v", session2.secrets)
	}

	// 5. Blank master password reuses existing Windows credential without overwriting.
	credMu.Lock()
	credStore["vw-prune-test"] = struct {
		user   string
		secret string
	}{user: fv.Email, secret: "rotated-in-windows"}
	credMu.Unlock()
	if _, err := session2.SaveSecrets(ctx, webui.SecretsInput{
		Host: fv.Server.URL, GrantType: "client_credentials", Scope: "api",
		ClientID: fv.ClientID, ClientSecret: "", Email: fv.Email,
		MasterPassword: "", StorageMode: store.StorageModeWindowsCred, TargetName: "vw-prune-test",
	}); err != nil {
		t.Fatal(err)
	}
	credMu.Lock()
	if writeCalls != 1 {
		credMu.Unlock()
		t.Fatalf("blank master password must not overwrite Windows credential, writeCalls=%d", writeCalls)
	}
	credMu.Unlock()
	if session2.secrets.MasterPassword != "rotated-in-windows" {
		t.Fatalf("expected reused Windows credential password, got mismatch")
	}
}

func TestCleanupLegacyEnvSecretsOnlyAfterSavedConfig(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	envPath := writeFakeEnv(t, fv) // contains legacy plaintext client_secret + target_name
	ctx := context.Background()

	session := newFakeSession(envPath, fv)
	defer session.close()

	// Before saving any WebUI config, cleanup must refuse and leave .env untouched.
	if removed, err := session.CleanupLegacyEnvSecrets(ctx); err == nil || len(removed) != 0 {
		t.Fatalf("cleanup without saved config must fail, removed=%v err=%v", removed, err)
	}
	rawBefore, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawBefore, []byte("client_secret="+fv.ClientSecret)) {
		t.Fatal("failed cleanup must not modify .env")
	}

	// Save complete config into SQLite.
	if _, err := session.SaveSecrets(ctx, webui.SecretsInput{
		Host: fv.Server.URL, GrantType: "client_credentials", Scope: "api",
		ClientID: fv.ClientID, ClientSecret: fv.ClientSecret, Email: fv.Email,
		MasterPassword: fv.Password, StorageMode: store.StorageModeSQLite,
	}); err != nil {
		t.Fatal(err)
	}
	view, err := session.GetSecrets(ctx)
	if err != nil || !view.LegacyEnvPlaintext {
		t.Fatalf("expected legacyEnvPlaintext=true before cleanup, view=%+v err=%v", view, err)
	}

	removed, err := session.CleanupLegacyEnvSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(removed, ",") != "target_name,client_secret" {
		t.Fatalf("unexpected removed keys: %v", removed)
	}
	rawAfter, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(rawAfter)
	if strings.Contains(after, fv.ClientSecret) || strings.Contains(after, "target_name=") {
		t.Fatalf(".env still contains legacy plaintext secret fields: %q", after)
	}
	if !strings.Contains(after, "VW_PRUNE_ENC_KEY=") {
		t.Fatal(".env lost VW_PRUNE_ENC_KEY")
	}
	view, err = session.GetSecrets(ctx)
	if err != nil || view.LegacyEnvPlaintext {
		t.Fatalf("expected legacyEnvPlaintext=false after cleanup, view=%+v err=%v", view, err)
	}

	// Fresh session must still resolve secrets purely from SQLite + .env key.
	fresh := &vaultSession{envPath: envPath, dbPath: filepath.Join(filepath.Dir(envPath), "test.db")}
	defer fresh.close()
	if err := fresh.ensureSecretsLoaded(); err != nil {
		t.Fatalf("reload after .env cleanup failed: %v", err)
	}
	if fresh.secrets.MasterPassword != fv.Password || fresh.secrets.ClientSecret != fv.ClientSecret {
		t.Fatal("resolved secrets mismatch after .env cleanup")
	}
}
