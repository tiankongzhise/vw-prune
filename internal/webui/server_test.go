package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/cred"
	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
	"github.com/tiankongzhise/vw-prune/internal/webui"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type env struct {
	srv   *webui.Server
	fv    *testutil.FakeVault
	clock *time.Time
}

func newTestEnv(t *testing.T, opts ...webui.Option) *env {
	t.Helper()
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fv.Close)

	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	opts = append([]webui.Option{webui.WithClock(func() time.Time { return clock })}, opts...)

	deps := webui.Dependencies{
		StatusFunc: func(ctx context.Context) webui.StatusResponse {
			return webui.StatusResponse{
				Host: fv.Server.URL, EnvLoaded: true, CredentialFound: true,
				MaskedEmail: cred.MaskEmail(fv.Email),
			}
		},
		PreviewFunc: func(ctx context.Context, req webui.PreviewRequest) (*vault.DeletePlan, error) {
			client := vault.NewClient(fv.Server.URL, fv.Server.Client())
			if _, err := client.FetchToken(ctx, "client_credentials", "api", fv.ClientID, fv.ClientSecret); err != nil {
				return nil, err
			}
			dv, err := vault.OpenVault(ctx, client, fv.Email, fv.Password)
			if err != nil {
				return nil, err
			}
			defer dv.Clear()
			return vault.BuildPlan(dv, vault.MatchOptions{
				Target: req.Target, Mode: req.Mode, IncludeDeleted: req.IncludeDeleted,
			})
		},
		ExecuteFunc: func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error) {
			client := vault.NewClient(fv.Server.URL, fv.Server.Client())
			client.SetToken(fv.AccessToken)
			return vault.ExecutePlan(ctx, client, plan, hard, nil)
		},
	}
	srv, err := webui.NewServer(testToken, deps, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, fv: fv, clock: &clock}
}

func (e *env) req(method, path, token string, body any, origin string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:54321"+path, &buf)
	r.Host = "127.0.0.1:54321"
	if token != "" {
		r.Header.Set("X-VW-Token", token)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w
}

func (e *env) createPreview(t *testing.T, target string) string {
	t.Helper()
	w := e.req("POST", "/api/web/preview", testToken, map[string]any{
		"target": target, "mode": "prefix", "includeDeleted": false,
	}, "http://127.0.0.1:54321")
	if w.Code != http.StatusOK {
		t.Fatalf("preview failed: status=%d body=%s", w.Code, w.Body.String())
	}
	var pr webui.PreviewResponse
	if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	if pr.PreviewID == "" {
		t.Fatal("empty previewId returned")
	}
	return pr.PreviewID
}

func TestStaticPagesAndSecurityHeaders(t *testing.T) {
	e := newTestEnv(t)
	for _, p := range []string{"/", "/index.html", "/app.js", "/style.css"} {
		w := e.req("GET", p, "", nil, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, w.Code)
		}
		h := w.Header()
		if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing cache/nosniff headers on %s", p)
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("unexpected CSP: %s", csp)
		}
	}
	// Verify strict CSP compatibility: index.html must not contain inline scripts or inline handlers.
	htmlBody := e.req("GET", "/", "", nil, "").Body.String()
	if strings.Contains(htmlBody, "<script>") || strings.Contains(htmlBody, "onclick=") {
		t.Fatal("index.html must not rely on inline script or inline event handlers under strict CSP")
	}
}

func TestTokenAuthOriginAndMethodGuards(t *testing.T) {
	e := newTestEnv(t)
	// Missing token -> 401 with security headers.
	w := e.req("GET", "/api/web/status", "", nil, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("401 response missing security headers")
	}
	if w := e.req("GET", "/api/web/status", "wrong-token", nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token expected 401, got %d", w.Code)
	}
	if w := e.req("GET", "/api/web/status", testToken, nil, ""); w.Code != http.StatusOK {
		t.Fatalf("valid token status expected 200, got %d", w.Code)
	}

	// Cross-origin Origin must be rejected even with a valid session token.
	for _, badOrigin := range []string{"https://evil.example", "http://127.0.0.1:9999", "http://evil.test"} {
		w := e.req("POST", "/api/web/preview", testToken, map[string]any{"target": "work"}, badOrigin)
		if w.Code != http.StatusForbidden {
			t.Fatalf("Origin %s expected 403, got %d", badOrigin, w.Code)
		}
	}
	// Wrong HTTP method -> 405.
	if w := e.req("GET", "/api/web/preview", testToken, nil, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on preview expected 405, got %d", w.Code)
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("guard tests must not trigger upstream writes")
	}
}

func TestPreviewDryRunXSSNameAndNoSecretLeak(t *testing.T) {
	e := newTestEnv(t)
	fID := "f-work"
	_ = e.fv.AddFolder(fID, "work")
	xssName := "<img src=x onerror=alert(1)>"
	_ = e.fv.AddCipher("c-xss", &fID, nil, xssName, false)

	w := e.req("POST", "/api/web/preview", testToken, map[string]any{"target": "work", "mode": "prefix"}, "http://127.0.0.1:54321")
	if w.Code != http.StatusOK {
		t.Fatalf("preview status %d", w.Code)
	}
	body := w.Body.String()
	// Secrets must never appear in JSON response.
	for _, secret := range []string{e.fv.Password, e.fv.ClientSecret, e.fv.AccessToken} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret value appeared in preview response!")
		}
	}
	// json.Encoder escapes HTML characters by default (< -> <), and browser uses textContent.
	if strings.Contains(body, xssName) {
		t.Fatal("expected HTML characters to be JSON-escaped by encoding/json")
	}
	var pr webui.PreviewResponse
	if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	if pr.CipherCount != 1 || pr.Ciphers[0].Name != xssName {
		t.Fatalf("expected XSS string returned as plain JSON text value, got %+v", pr.Ciphers)
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("preview must issue zero upstream delete requests")
	}
}

func TestExecuteRequiresExactYES(t *testing.T) {
	e := newTestEnv(t)
	fID := "f1"
	_ = e.fv.AddFolder(fID, "work")
	_ = e.fv.AddCipher("c1", &fID, nil, "item1", false)
	pid := e.createPreview(t, "work")

	for _, bad := range []string{"", "yes", "Yes", "YES ", " YES", "ok"} {
		w := e.req("POST", "/api/web/execute", testToken, map[string]any{
			"previewId": pid, "confirmText": bad, "hard": false,
		}, "http://127.0.0.1:54321")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("confirmText=%q expected 400, got %d", bad, w.Code)
		}
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("failed confirmation checks must cause zero upstream writes")
	}

	// Correct YES on the same ticket executes exactly once.
	w := e.req("POST", "/api/web/execute", testToken, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": false,
	}, "http://127.0.0.1:54321")
	if w.Code != http.StatusOK {
		t.Fatalf("valid YES expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	attempts := e.fv.WriteAttempts()
	if len(attempts) != 2 || attempts[0].Method != "PUT" || attempts[1].Method != "DELETE" {
		t.Fatalf("expected 1 soft-delete batch + 1 folder delete, got %+v", attempts)
	}
}

func TestExecuteTicketOneTimeNoReplayAndExpiry(t *testing.T) {
	e := newTestEnv(t, webui.WithTicketTTL(time.Minute))
	fID := "f1"
	_ = e.fv.AddFolder(fID, "work")
	_ = e.fv.AddCipher("c1", &fID, nil, "item1", false)
	pid := e.createPreview(t, "work")

	// First execute succeeds.
	w := e.req("POST", "/api/web/execute", testToken, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": true,
	}, "http://127.0.0.1:54321")
	if w.Code != http.StatusOK {
		t.Fatalf("first execute expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	attemptsAfterFirst := len(e.fv.WriteAttempts())
	if attemptsAfterFirst == 0 || e.fv.WriteAttempts()[0].Method != http.MethodDelete || e.fv.WriteAttempts()[0].Path != "/api/ciphers" {
		t.Fatalf("hard=true must call DELETE /api/ciphers, got %+v", e.fv.WriteAttempts())
	}

	// Replay with identical body is rejected without any new upstream write.
	replay := e.req("POST", "/api/web/execute", testToken, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": true,
	}, "http://127.0.0.1:54321")
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed previewId expected 400, got %d", replay.Code)
	}
	if len(e.fv.WriteAttempts()) != attemptsAfterFirst {
		t.Fatal("replay caused additional upstream writes!")
	}

	// Unknown ticket rejected.
	unk := e.req("POST", "/api/web/execute", testToken, map[string]any{
		"previewId": "nonexistent", "confirmText": "YES", "hard": false,
	}, "http://127.0.0.1:54321")
	if unk.Code != http.StatusBadRequest {
		t.Fatalf("unknown ticket expected 400, got %d", unk.Code)
	}

	// Expiry test with explicit mutable clock.
	cur := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fv2, _ := testutil.NewFakeVault()
	defer fv2.Close()
	pid2Folder := "g1"
	_ = fv2.AddFolder(pid2Folder, "work")
	_ = fv2.AddCipher("g1c", &pid2Folder, nil, "n", false)

	srv2, err := webui.NewServer(testToken, webui.Dependencies{
		PreviewFunc: func(ctx context.Context, req webui.PreviewRequest) (*vault.DeletePlan, error) {
			return &vault.DeletePlan{Folders: []vault.FolderItem{{ID: pid2Folder, Name: "work"}}}, nil
		},
		ExecuteFunc: func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error) {
			t.Fatal("ExecuteFunc must NOT be called for expired tickets")
			return nil, nil
		},
	}, webui.WithClock(func() time.Time { return cur }), webui.WithTicketTTL(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	doExp := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		r := httptest.NewRequest(method, "http://127.0.0.1:54321"+path, &buf)
		r.Header.Set("X-VW-Token", testToken)
		w := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(w, r)
		return w
	}
	wp := doExp("POST", "/api/web/preview", map[string]any{"target": "work"})
	var pr webui.PreviewResponse
	_ = json.Unmarshal(wp.Body.Bytes(), &pr)
	cur = cur.Add(2 * time.Minute) // jump beyond 1-minute TTL
	we := doExp("POST", "/api/web/execute", map[string]any{"previewId": pr.PreviewID, "confirmText": "YES"})
	if we.Code != http.StatusBadRequest {
		t.Fatalf("expired ticket expected 400, got %d", we.Code)
	}
}

func TestFaviconAndShutdownEndpoint(t *testing.T) {
	// Favicon is embedded and served with image/x-icon without token.
	e := newTestEnv(t)
	wf := e.req("GET", "/favicon.ico", "", nil, "")
	if wf.Code != http.StatusOK || wf.Header().Get("Content-Type") != "image/x-icon" {
		t.Fatalf("favicon expected 200 image/x-icon, got %d %s", wf.Code, wf.Header().Get("Content-Type"))
	}
	body := wf.Body.Bytes()
	if len(body) < 6 || body[0] != 0 || body[1] != 0 || body[2] != 1 || body[3] != 0 {
		t.Fatal("favicon does not have ICO header magic")
	}

	// Shutdown disabled (ShutdownFunc nil) -> 503.
	wsNil := e.req("POST", "/api/web/shutdown", testToken, map[string]any{}, "http://127.0.0.1:54321")
	if wsNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ShutdownFunc is nil, got %d", wsNil.Code)
	}

	// Enabled shutdown with guarded auth / method / origin checks.
	shutdownCh := make(chan int, 1)
	calls := 0
	fID := "f-shut"
	_ = e.fv.AddFolder(fID, "work")
	_ = e.fv.AddCipher("c-shut", &fID, nil, "item-shut", false)
	pid := e.createPreview(t, "work")
	_ = pid

	srv, err := webui.NewServer(testToken, webui.Dependencies{
		StatusFunc:   func(ctx context.Context) webui.StatusResponse { return webui.StatusResponse{EnvLoaded: true} },
		ShutdownFunc: func() { calls++; shutdownCh <- calls },
	}, webui.WithClock(func() time.Time { return *e.clock }))
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv

	if w := e.req("GET", "/api/web/shutdown", testToken, nil, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET shutdown expected 405, got %d", w.Code)
	}
	if w := e.req("POST", "/api/web/shutdown", "wrong-token", map[string]any{}, "http://127.0.0.1:54321"); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token shutdown expected 401, got %d", w.Code)
	}
	if w := e.req("POST", "/api/web/shutdown", testToken, map[string]any{}, "https://evil.example.com"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin shutdown expected 403, got %d", w.Code)
	}
	select {
	case <-shutdownCh:
		t.Fatal("unauthorized requests must not trigger shutdown")
	case <-time.After(250 * time.Millisecond):
	}

	wOK := e.req("POST", "/api/web/shutdown", testToken, map[string]any{}, "http://127.0.0.1:54321")
	if wOK.Code != http.StatusOK || !strings.Contains(wOK.Body.String(), "shutting_down") {
		t.Fatalf("valid shutdown expected 200, got %d body=%s", wOK.Code, wOK.Body.String())
	}
	// Repeated shutdown call is idempotent (still 200, single callback).
	if w := e.req("POST", "/api/web/shutdown", testToken, map[string]any{}, "http://127.0.0.1:54321"); w.Code != http.StatusOK {
		t.Fatalf("repeated shutdown expected 200, got %d", w.Code)
	}

	// Subsequent preview/status/execute are rejected with 503 while shutting down.
	if w := e.req("POST", "/api/web/preview", testToken, map[string]any{"target": "work"}, "http://127.0.0.1:54321"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("preview after shutdown expected 503, got %d", w.Code)
	}
	if w := e.req("GET", "/api/web/status", testToken, nil, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status after shutdown expected 503, got %d", w.Code)
	}

	select {
	case <-shutdownCh:
	case <-time.After(3 * time.Second):
		t.Fatal("ShutdownFunc was not called asynchronously")
	}
	time.Sleep(250 * time.Millisecond)
	if calls != 1 {
		t.Fatalf("expected ShutdownFunc called exactly once, got %d", calls)
	}
}

func TestFoldersEndpointReadOnlyAndGuarded(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	f1, f2 := "f1", "f2"
	_ = fv.AddFolder(f1, "work")
	_ = fv.AddFolder(f2, "work/sub")
	_ = fv.AddCipher("c1", &f1, nil, "item-1", false)
	_ = fv.AddCipher("c2", &f2, nil, "item-2", false)
	orgID := "org-1"
	_ = fv.AddOrgCipherUndecryptable("c-org", &f1, &orgID)

	srv, err := webui.NewServer(testToken, webui.Dependencies{
		FoldersFunc: func(ctx context.Context) (*vault.FolderCatalog, error) {
			client := vault.NewClient(fv.Server.URL, fv.Server.Client())
			client.SetToken(fv.AccessToken)
			dv, err := vault.OpenVault(ctx, client, fv.Email, fv.Password)
			if err != nil {
				return nil, err
			}
			defer dv.Clear()
			return vault.BuildFolderCatalog(dv)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, tok, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:54321/api/web/folders", strings.NewReader("{}"))
		r.Host = "127.0.0.1:54321"
		if tok != "" {
			r.Header.Set("X-VW-Token", tok)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	if w := call(http.MethodPost, "", "http://127.0.0.1:54321"); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing token expected 401, got %d", w.Code)
	}
	if w := call(http.MethodPost, testToken, "https://evil.example.com"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin expected 403, got %d", w.Code)
	}
	if w := call(http.MethodGet, testToken, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET expected 405, got %d", w.Code)
	}

	w := call(http.MethodPost, testToken, "http://127.0.0.1:54321")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var cat vault.FolderCatalog
	if err := json.Unmarshal(w.Body.Bytes(), &cat); err != nil {
		t.Fatal(err)
	}
	if cat.FolderCount != 2 || cat.Folders[0].Name != "work" || cat.Folders[1].Name != "work/sub" {
		t.Fatalf("unexpected folders returned: %+v", cat.Folders)
	}
	if len(fv.WriteAttempts()) != 0 {
		t.Fatal("listing folders must cause ZERO upstream write attempts")
	}
	if strings.Contains(w.Body.String(), fv.ClientSecret) || strings.Contains(w.Body.String(), fv.AccessToken) {
		t.Fatal("folders response leaked secret or access token")
	}
}
