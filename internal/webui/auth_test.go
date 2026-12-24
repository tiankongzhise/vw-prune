package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
	"github.com/tiankongzhise/vw-prune/internal/webui"
)

type fakeAuth struct {
	mu        sync.Mutex
	loginPass string
	mustChg   bool
	secondary string
}

func newFakeAuth() *fakeAuth {
	return &fakeAuth{loginPass: "admin", mustChg: true}
}

func (a *fakeAuth) VerifyLoginPassword(password string) (bool, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if password != a.loginPass {
		return false, false, nil
	}
	mc := a.mustChg || password == "admin"
	if password == "admin" {
		a.mustChg = true
	}
	return true, mc, nil
}

func (a *fakeAuth) ChangeLoginPassword(oldPassword, newPassword string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if oldPassword != a.loginPass {
		return errTest("当前登录密码错误")
	}
	if len(newPassword) < 8 || strings.EqualFold(strings.TrimSpace(newPassword), "admin") {
		return errTest("新密码不符合强度要求")
	}
	if newPassword == oldPassword {
		return errTest("新密码不能与当前密码相同")
	}
	a.loginPass = newPassword
	a.mustChg = false
	return nil
}

func (a *fakeAuth) HasSecondaryPassword() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.secondary != "", nil
}

func (a *fakeAuth) SetSecondaryPassword(oldSecondary, newSecondary string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.secondary != "" && oldSecondary != a.secondary {
		return errTest("当前二级密码错误")
	}
	if len(newSecondary) < 8 || strings.EqualFold(strings.TrimSpace(newSecondary), "admin") {
		return errTest("二级密码不符合强度要求")
	}
	a.secondary = newSecondary
	return nil
}

func (a *fakeAuth) VerifySecondaryPassword(password string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.secondary == "" {
		return false, nil
	}
	return password == a.secondary, nil
}

type errTest string

func (e errTest) Error() string { return string(e) }

type authEnv struct {
	srv            *webui.Server
	fv             *testutil.FakeVault
	auth           *fakeAuth
	mu             sync.Mutex
	savedIn        *webui.SecretsInput
	view           webui.SecretsView
	cleanupCalls   int
	cleanupRemoved []string
}

func newAuthEnv(t *testing.T) *authEnv {
	t.Helper()
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fv.Close)
	ae := &authEnv{fv: fv, auth: newFakeAuth()}
	deps := webui.Dependencies{
		Auth: ae.auth,
		StatusFunc: func(ctx context.Context) webui.StatusResponse {
			return webui.StatusResponse{Host: fv.Server.URL, EnvLoaded: true, CredentialFound: true}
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
			return vault.BuildPlan(dv, vault.MatchOptions{Target: req.Target, Mode: req.Mode, IncludeDeleted: req.IncludeDeleted})
		},
		ExecuteFunc: func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error) {
			client := vault.NewClient(fv.Server.URL, fv.Server.Client())
			client.SetToken(fv.AccessToken)
			return vault.ExecutePlan(ctx, client, plan, hard, nil)
		},
		SecretsGetFunc: func(ctx context.Context) (webui.SecretsView, error) {
			ae.mu.Lock()
			defer ae.mu.Unlock()
			return ae.view, nil
		},
		SecretsSaveFunc: func(ctx context.Context, in webui.SecretsInput) (webui.SecretsView, error) {
			ae.mu.Lock()
			copyIn := in
			ae.savedIn = &copyIn
			ae.view = webui.SecretsView{
				Host: in.Host, GrantType: in.GrantType, Scope: in.Scope, ClientID: in.ClientID,
				Email: in.Email, StorageMode: in.StorageMode, TargetName: in.TargetName,
				HasClientSecret: in.ClientSecret != "", HasMasterPassword: in.MasterPassword != "",
			}
			v := ae.view
			ae.mu.Unlock()
			return v, nil
		},
		CleanupLegacyEnvFunc: func(ctx context.Context) ([]string, error) {
			ae.mu.Lock()
			defer ae.mu.Unlock()
			ae.cleanupCalls++
			ae.view.LegacyEnvPlaintext = false
			removed := append([]string(nil), ae.cleanupRemoved...)
			return removed, nil
		},
	}
	srv, err := webui.NewServer(testToken, deps)
	if err != nil {
		t.Fatal(err)
	}
	ae.srv = srv
	return ae
}

func (e *authEnv) do(method, path, authToken string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:54321"+path, &buf)
	r.Host = "127.0.0.1:54321"
	r.Header.Set("X-VW-Token", testToken)
	if authToken != "" {
		r.Header.Set("X-Auth-Token", authToken)
	}
	if body != nil {
		r.Header.Set("Origin", "http://127.0.0.1:54321")
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w
}

func (e *authEnv) login(t *testing.T, password string) webui.LoginResponse {
	t.Helper()
	w := e.do("POST", "/api/web/login", "", map[string]any{"password": password})
	if w.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	var lr webui.LoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &lr); err != nil {
		t.Fatal(err)
	}
	return lr
}

func (e *authEnv) loginAndChange(t *testing.T, newPassword string) string {
	t.Helper()
	lr := e.login(t, "admin")
	if !lr.MustChangePassword {
		t.Fatal("default admin login must report mustChangePassword")
	}
	w := e.do("POST", "/api/web/auth/password", lr.AuthToken, map[string]any{
		"oldPassword": "admin", "newPassword": newPassword,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", w.Code, w.Body.String())
	}
	return lr.AuthToken
}

func TestAuthDefaultAdminForcedPasswordChange(t *testing.T) {
	e := newAuthEnv(t)

	// Not logged in: protected endpoints require login session.
	if w := e.do("GET", "/api/web/status", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without login session, got %d", w.Code)
	}
	// Auth state without session reports authenticated=false.
	w := e.do("GET", "/api/web/auth/state", "", nil)
	var st webui.AuthStateResponse
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	if st.Authenticated || !st.AuthRequired {
		t.Fatalf("unexpected auth state: %+v", st)
	}
	// Wrong password rejected.
	if w := e.do("POST", "/api/web/login", "", map[string]any{"password": "wrong"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password expected 401, got %d", w.Code)
	}

	lr := e.login(t, "admin")
	if !lr.MustChangePassword || lr.AuthToken == "" {
		t.Fatalf("admin login must force change: %+v", lr)
	}

	// While mustChange is true, everything except password change / logout / shutdown is blocked.
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/web/status", nil},
		{"GET", "/api/web/secrets", nil},
		{"POST", "/api/web/preview", map[string]any{"target": "work"}},
		{"POST", "/api/web/secondary-password", map[string]any{"newSecondaryPassword": "Sec0nd-Pass!"}},
	} {
		w := e.do(tc.method, tc.path, lr.AuthToken, tc.body)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "must_change_password") {
			t.Fatalf("%s %s expected 403 must_change_password, got %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Weak new password rejected.
	if w := e.do("POST", "/api/web/auth/password", lr.AuthToken, map[string]any{"oldPassword": "admin", "newPassword": "admin"}); w.Code != http.StatusBadRequest {
		t.Fatalf("admin->admin must be rejected, got %d", w.Code)
	}

	// Second session gets revoked when password changes.
	lr2 := e.login(t, "admin")
	w = e.do("POST", "/api/web/auth/password", lr.AuthToken, map[string]any{
		"oldPassword": "admin", "newPassword": "MyNew-Login-Pass1",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/api/web/status", lr2.AuthToken, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("other sessions must be revoked after password change, got %d", w.Code)
	}
	// Current session upgraded and can access status.
	w = e.do("GET", "/api/web/status", lr.AuthToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status after password change expected 200, got %d %s", w.Code, w.Body.String())
	}
	var stResp webui.StatusResponse
	_ = json.Unmarshal(w.Body.Bytes(), &stResp)
	if stResp.MustChangePassword || stResp.SecondaryPasswordSet {
		t.Fatalf("unexpected status flags: %+v", stResp)
	}
	// Login with new password works without forced change; old admin no longer works.
	if lrNew := e.login(t, "MyNew-Login-Pass1"); lrNew.MustChangePassword {
		t.Fatal("new password must not force change")
	}
	if w := e.do("POST", "/api/web/login", "", map[string]any{"password": "admin"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("old admin password must be rejected after change, got %d", w.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newAuthEnv(t)
	for i := 0; i < 5; i++ {
		w := e.do("POST", "/api/web/login", "", map[string]any{"password": "bad"})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i, w.Code)
		}
	}
	w := e.do("POST", "/api/web/login", "", map[string]any{"password": "admin"})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt must be locked out with 429, got %d", w.Code)
	}
}

func TestSecondaryPasswordGateOnExecute(t *testing.T) {
	e := newAuthEnv(t)
	fID := "f1"
	_ = e.fv.AddFolder(fID, "work")
	_ = e.fv.AddCipher("c1", &fID, nil, "item1", false)

	authTok := e.loginAndChange(t, "MyNew-Login-Pass1")

	// Create preview.
	w := e.do("POST", "/api/web/preview", authTok, map[string]any{"target": "work", "mode": "prefix"})
	if w.Code != http.StatusOK {
		t.Fatalf("preview failed: %d %s", w.Code, w.Body.String())
	}
	var pr webui.PreviewResponse
	_ = json.Unmarshal(w.Body.Bytes(), &pr)
	pid := pr.PreviewID

	// 1. No secondary password configured yet -> 403, ticket NOT consumed, zero writes.
	w = e.do("POST", "/api/web/execute", authTok, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": false, "secondaryPassword": "anything",
	})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "secondary_password_not_set") {
		t.Fatalf("expected 403 secondary_password_not_set, got %d %s", w.Code, w.Body.String())
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("execute without secondary password configured must not write")
	}

	// 2. Configure secondary password.
	if w := e.do("POST", "/api/web/secondary-password", authTok, map[string]any{
		"oldSecondaryPassword": "", "newSecondaryPassword": "short",
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("weak secondary password expected 400, got %d", w.Code)
	}
	if w := e.do("POST", "/api/web/secondary-password", authTok, map[string]any{
		"oldSecondaryPassword": "", "newSecondaryPassword": "Sec0nd-Delete-Pass!",
	}); w.Code != http.StatusOK {
		t.Fatalf("set secondary password failed: %d %s", w.Code, w.Body.String())
	}

	// 3. Wrong secondary password -> 403, ticket remains usable, zero writes.
	w = e.do("POST", "/api/web/execute", authTok, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": false, "secondaryPassword": "wrong-secondary",
	})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "bad_secondary_password") {
		t.Fatalf("expected 403 bad_secondary_password, got %d %s", w.Code, w.Body.String())
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("wrong secondary password must not trigger writes")
	}

	// 4. Correct secondary password + YES executes and consumes ticket.
	w = e.do("POST", "/api/web/execute", authTok, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": false, "secondaryPassword": "Sec0nd-Delete-Pass!",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("valid execute expected 200, got %d %s", w.Code, w.Body.String())
	}
	if len(e.fv.WriteAttempts()) != 2 {
		t.Fatalf("expected 2 upstream writes, got %+v", e.fv.WriteAttempts())
	}
	// Ticket replay still rejected.
	w = e.do("POST", "/api/web/execute", authTok, map[string]any{
		"previewId": pid, "confirmText": "YES", "hard": false, "secondaryPassword": "Sec0nd-Delete-Pass!",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("replayed ticket expected 400, got %d", w.Code)
	}
}

func TestSecondaryPasswordRateLimit(t *testing.T) {
	e := newAuthEnv(t)
	fID := "f1"
	_ = e.fv.AddFolder(fID, "work")
	_ = e.fv.AddCipher("c1", &fID, nil, "item1", false)
	authTok := e.loginAndChange(t, "MyNew-Login-Pass1")
	_ = e.do("POST", "/api/web/secondary-password", authTok, map[string]any{"newSecondaryPassword": "Sec0nd-Delete-Pass!"})
	w := e.do("POST", "/api/web/preview", authTok, map[string]any{"target": "work"})
	var pr webui.PreviewResponse
	_ = json.Unmarshal(w.Body.Bytes(), &pr)

	for i := 0; i < 5; i++ {
		w = e.do("POST", "/api/web/execute", authTok, map[string]any{
			"previewId": pr.PreviewID, "confirmText": "YES", "secondaryPassword": "bad",
		})
		if w.Code != http.StatusForbidden {
			t.Fatalf("attempt %d expected 403, got %d", i, w.Code)
		}
	}
	w = e.do("POST", "/api/web/execute", authTok, map[string]any{
		"previewId": pr.PreviewID, "confirmText": "YES", "secondaryPassword": "Sec0nd-Delete-Pass!",
	})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated secondary failures, got %d", w.Code)
	}
	if len(e.fv.WriteAttempts()) != 0 {
		t.Fatal("rate-limited attempts must not write")
	}
}

func TestSecretsEndpointsValidationAndNoEcho(t *testing.T) {
	e := newAuthEnv(t)
	authTok := e.loginAndChange(t, "MyNew-Login-Pass1")

	// Unauthenticated request rejected.
	if w := e.do("GET", "/api/web/secrets", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without login, got %d", w.Code)
	}

	// windows_cred requires explicit TargetName.
	w := e.do("POST", "/api/web/secrets", authTok, map[string]any{
		"host": "https://vw.example.com", "clientId": "cid", "clientSecret": "csec",
		"email": "u@example.com", "masterPassword": "mp", "storageMode": "windows_cred", "targetName": "",
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "TargetName") {
		t.Fatalf("missing targetName expected 400 mentioning TargetName, got %d %s", w.Code, w.Body.String())
	}

	// Valid sqlite save: response must not echo secrets.
	const csec = "very-secret-client-secret-123"
	const mpw = "very-secret-master-password-456"
	w = e.do("POST", "/api/web/secrets", authTok, map[string]any{
		"host": "https://vw.example.com/", "grantType": "client_credentials", "scope": "api",
		"clientId": "cid", "clientSecret": csec, "email": "u@example.com",
		"masterPassword": mpw, "storageMode": "sqlite", "targetName": "",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("save secrets expected 200, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), csec) || strings.Contains(w.Body.String(), mpw) {
		t.Fatal("secrets response echoed plaintext secret!")
	}
	e.mu.Lock()
	if e.savedIn == nil || e.savedIn.ClientSecret != csec || e.savedIn.MasterPassword != mpw || e.savedIn.Host != "https://vw.example.com" {
		e.mu.Unlock()
		t.Fatalf("saved input mismatch: %+v", e.savedIn)
	}
	e.mu.Unlock()

	// GET secrets returns only metadata flags.
	w = e.do("GET", "/api/web/secrets", authTok, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get secrets expected 200, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), csec) || strings.Contains(w.Body.String(), mpw) {
		t.Fatal("GET secrets leaked plaintext secret!")
	}
	var view webui.SecretsView
	_ = json.Unmarshal(w.Body.Bytes(), &view)
	if !view.HasClientSecret || !view.HasMasterPassword || view.StorageMode != "sqlite" {
		t.Fatalf("unexpected secrets view: %+v", view)
	}

	// windows_cred with explicit TargetName accepted.
	w = e.do("POST", "/api/web/secrets", authTok, map[string]any{
		"host": "https://vw.example.com", "clientId": "cid", "clientSecret": csec,
		"email": "u@example.com", "masterPassword": "", "storageMode": "windows_cred", "targetName": "vw-prune-prod",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("windows_cred save expected 200, got %d %s", w.Code, w.Body.String())
	}
	e.mu.Lock()
	if e.savedIn.TargetName != "vw-prune-prod" || e.savedIn.StorageMode != "windows_cred" {
		e.mu.Unlock()
		t.Fatalf("windows_cred input mismatch: %+v", e.savedIn)
	}
	e.mu.Unlock()
}

func TestCleanupLegacyEnvEndpointRequiresLoginAndReturnsRemovedKeys(t *testing.T) {
	e := newAuthEnv(t)
	e.mu.Lock()
	e.cleanupRemoved = []string{"client_secret", "target_name"}
	e.view.LegacyEnvPlaintext = true
	e.mu.Unlock()

	// Not logged in: rejected, callback not invoked.
	if w := e.do("POST", "/api/web/secrets/cleanup-env", "", map[string]any{}); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without login session, got %d", w.Code)
	}
	e.mu.Lock()
	if e.cleanupCalls != 0 {
		e.mu.Unlock()
		t.Fatal("cleanup callback must not run without login")
	}
	e.mu.Unlock()

	tok := e.loginAndChange(t, "NewPass-1234")
	w := e.do("POST", "/api/web/secrets/cleanup-env", tok, map[string]any{})
	if w.Code != http.StatusOK {
		t.Fatalf("cleanup expected 200, got %d %s", w.Code, w.Body.String())
	}
	var resp webui.CleanupEnvResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if strings.Join(resp.RemovedKeys, ",") != "client_secret,target_name" {
		t.Fatalf("unexpected removedKeys: %+v", resp.RemovedKeys)
	}
	e.mu.Lock()
	if e.cleanupCalls != 1 {
		e.mu.Unlock()
		t.Fatalf("expected cleanup callback once, got %d", e.cleanupCalls)
	}
	e.mu.Unlock()

	// GET secrets no longer advertises legacy plaintext fields.
	w = e.do("GET", "/api/web/secrets", tok, nil)
	var view webui.SecretsView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.LegacyEnvPlaintext {
		t.Fatal("legacyEnvPlaintext should be false after cleanup")
	}
}

func TestStaticUIAuthElementsAndNoUnsafeDOMOrStorage(t *testing.T) {
	e := newAuthEnv(t)
	html := e.do("GET", "/", "", nil).Body.String()
	for _, id := range []string{
		"login-card", "force-change-card", "secrets-card", "security-card",
		"secondary-password-input", "mode-sqlite", "mode-windows", "sec-target-name",
		"btn-login", "btn-force-change", "btn-save-secrets", "btn-save-secondary",
		"main-nav", "view-workspace", "view-settings",
		"nav-workspace", "nav-settings", "tab-secrets", "tab-login", "tab-secondary",
		"settings-panel-secrets", "settings-panel-login", "settings-panel-secondary",
		"legacy-env-warning", "btn-cleanup-env", "cleanup-env-msg",
	} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Fatalf("index.html missing element id=%q", id)
		}
	}
	if strings.Contains(html, "<script>") || strings.Contains(html, "onclick=") {
		t.Fatal("index.html must not use inline script or inline event handlers under strict CSP")
	}
	js := e.do("GET", "/app.js", "", nil).Body.String()
	for _, forbidden := range []string{"innerHTML", "outerHTML", "localStorage", "sessionStorage", "document.cookie", "eval("} {
		if strings.Contains(js, forbidden) {
			t.Fatalf("app.js must not use %q (XSS / client-side secret persistence red line)", forbidden)
		}
	}
}
