package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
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

func newFakeSession(envPath string, fv *testutil.FakeVault) *vaultSession {
	return &vaultSession{
		envPath: envPath,
		readCred: func(target string) (string, []byte, error) {
			// Fresh slice per call so session cleanup never mutates test fixtures.
			return fv.Email, []byte(fv.Password), nil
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

	// 1. Default dry-run: prints matches, zero writes.
	session := newFakeSession(envPath, fv)
	var out bytes.Buffer
	opts := vault.MatchOptions{Target: "work", Mode: "prefix"}
	if err := runCLI(ctx, session, opts, false, false, true, &out, strings.NewReader("")); err != nil {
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
	out.Reset()
	if err := runCLI(ctx, session2, opts, false, false, false, &out, strings.NewReader("yes\n")); err != nil {
		t.Fatal(err)
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("lowercase 'yes' must NOT confirm deletion")
	}

	// 3. Interactive with exact YES: executes soft delete on matched folder only.
	session3 := newFakeSession(envPath, fv)
	out.Reset()
	if err := runCLI(ctx, session3, opts, false, false, false, &out, strings.NewReader("YES\n")); err != nil {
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
	var out bytes.Buffer
	// dryRun=true but explicit confirm=true overrides dry-run per spec (--confirm trigger).
	if err := runCLI(context.Background(), session, vault.MatchOptions{Target: "temp", Mode: "prefix"}, true, true, true, &out, strings.NewReader("")); err != nil {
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
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	buf := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		done <- runWeb(runCtx, "127.0.0.1:0", false, false, "nonexistent.env", buf)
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
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	buf := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		done <- runWeb(runCtx, "127.0.0.1:0", false, false, "nonexistent.env", buf)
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

	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/web/shutdown", strings.NewReader("{}"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VW-Token", tok)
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
