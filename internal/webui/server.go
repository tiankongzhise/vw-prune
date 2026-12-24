package webui

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/vault"
)

//go:embed static/index.html static/app.js static/style.css static/favicon.ico
var staticFiles embed.FS

// DefaultTicketTTL is how long a preview ticket remains valid.
const DefaultTicketTTL = 5 * time.Minute

// StatusResponse is non-sensitive configuration state shown in the browser.
type StatusResponse struct {
	Host                 string `json:"host"`
	EnvLoaded            bool   `json:"envLoaded"`
	CredentialFound      bool   `json:"credentialFound"`
	MaskedEmail          string `json:"maskedEmail,omitempty"`
	Message              string `json:"message,omitempty"`
	StorageMode          string `json:"storageMode,omitempty"`
	TargetName           string `json:"targetName,omitempty"`
	ClientIDConfigured   bool   `json:"clientIdConfigured"`
	SecondaryPasswordSet bool   `json:"secondaryPasswordSet"`
	MustChangePassword   bool   `json:"mustChangePassword"`
}

// SecretsInput is the JSON body for POST /api/web/secrets.
// Secret fields are accepted once, encrypted/forwarded server-side, and never
// returned in any response.
type SecretsInput struct {
	Host           string `json:"host"`
	GrantType      string `json:"grantType"`
	Scope          string `json:"scope"`
	ClientID       string `json:"clientId"`
	ClientSecret   string `json:"clientSecret"`
	Email          string `json:"email"`
	MasterPassword string `json:"masterPassword"`
	StorageMode    string `json:"storageMode"`
	TargetName     string `json:"targetName"`
}

// SecretsView is the non-secret view returned by GET/POST /api/web/secrets.
// It only reveals whether secrets are stored, never their values.
type SecretsView struct {
	Host               string `json:"host"`
	GrantType          string `json:"grantType"`
	Scope              string `json:"scope"`
	ClientID           string `json:"clientId"`
	Email              string `json:"email"`
	StorageMode        string `json:"storageMode"`
	TargetName         string `json:"targetName"`
	HasClientSecret    bool   `json:"hasClientSecret"`
	HasMasterPassword  bool   `json:"hasMasterPassword"`
	WindowsCredSupport bool   `json:"windowsCredSupported"`
	LegacyEnvPlaintext bool   `json:"legacyEnvPlaintext"`
}

// CleanupEnvResponse reports which legacy plaintext keys were removed from .env.
type CleanupEnvResponse struct {
	RemovedKeys []string `json:"removedKeys"`
}

// PreviewRequest is the JSON body for POST /api/web/preview.
type PreviewRequest struct {
	Target         string `json:"target"`
	Mode           string `json:"mode"`
	IncludeDeleted bool   `json:"includeDeleted"`
}

// PreviewResponse returns decrypted folder/cipher names and a preview ticket.
type PreviewResponse struct {
	PreviewID            string             `json:"previewId"`
	ExpiresInSeconds     int                `json:"expiresInSeconds"`
	Folders              []vault.FolderItem `json:"folders"`
	Ciphers              []vault.CipherItem `json:"ciphers"`
	FolderCount          int                `json:"folderCount"`
	CipherCount          int                `json:"cipherCount"`
	SkippedOrgCount      int                `json:"skippedOrgCount"`
	SkippedUnreadableCnt int                `json:"skippedUnreadableCount"`
	FilteredTrashCount   int                `json:"filteredTrashCount"`
}

// ExecuteRequest is the JSON body for POST /api/web/execute.
type ExecuteRequest struct {
	PreviewID         string `json:"previewId"`
	ConfirmText       string `json:"confirmText"`
	Hard              bool   `json:"hard"`
	SecondaryPassword string `json:"secondaryPassword"`
}

// ExecuteResponse reports the result (or partial progress on failure).
type ExecuteResponse struct {
	Result *vault.ExecResult `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// Dependencies decouples HTTP handlers from credentials, HTTP clients and crypto.
type Dependencies struct {
	StatusFunc           func(ctx context.Context) StatusResponse
	FoldersFunc          func(ctx context.Context) (*vault.FolderCatalog, error) // optional read-only folder catalog
	PreviewFunc          func(ctx context.Context, req PreviewRequest) (*vault.DeletePlan, error)
	ExecuteFunc          func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error)
	ShutdownFunc         func() // optional; enables POST /api/web/shutdown when non-nil
	Auth                 AuthBackend
	SecretsGetFunc       func(ctx context.Context) (SecretsView, error)                  // optional; enables GET /api/web/secrets
	SecretsSaveFunc      func(ctx context.Context, in SecretsInput) (SecretsView, error) // optional; enables POST /api/web/secrets
	CleanupLegacyEnvFunc func(ctx context.Context) ([]string, error)                     // optional; enables POST /api/web/secrets/cleanup-env
}

type cachedPlan struct {
	plan      *vault.DeletePlan
	expiresAt time.Time
}

// Option customizes a Server (primarily for deterministic tests).
type Option func(*Server)

// WithTicketTTL overrides the preview ticket lifetime.
func WithTicketTTL(ttl time.Duration) Option {
	return func(s *Server) {
		if ttl > 0 {
			s.ttl = ttl
		}
	}
}

// WithClock overrides the clock used for ticket expiry checks.
func WithClock(now func() time.Time) Option {
	return func(s *Server) {
		if now != nil {
			s.now = now
		}
	}
}

// WithSessionTTL overrides the WebUI login session lifetime.
func WithSessionTTL(ttl time.Duration) Option {
	return func(s *Server) {
		if ttl > 0 {
			s.sessionTTL = ttl
		}
	}
}

// Server serves the embedded UI and authenticated local JSON API.
type Server struct {
	token string
	deps  Dependencies
	ttl   time.Duration
	now   func() time.Time

	auth       AuthBackend
	sessionTTL time.Duration

	mu             sync.Mutex
	plans          map[string]*cachedPlan
	sessions       map[string]*authSession
	loginFails     map[string]*failTracker
	secondaryFails map[string]*failTracker
	shuttingDown   bool

	indexHTML  []byte
	appJS      []byte
	styleCSS   []byte
	faviconICO []byte
}

// GenerateToken returns a 256-bit cryptographically random hex token.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewServer creates a WebUI Server. If token is empty a fresh random token is generated.
func NewServer(token string, deps Dependencies, opts ...Option) (*Server, error) {
	if token == "" {
		var err error
		token, err = GenerateToken()
		if err != nil {
			return nil, err
		}
	}
	s := &Server{
		token:          token,
		deps:           deps,
		ttl:            DefaultTicketTTL,
		now:            time.Now,
		auth:           deps.Auth,
		sessionTTL:     DefaultSessionTTL,
		plans:          make(map[string]*cachedPlan),
		sessions:       make(map[string]*authSession),
		loginFails:     make(map[string]*failTracker),
		secondaryFails: make(map[string]*failTracker),
	}
	for _, opt := range opts {
		opt(s)
	}
	var err error
	if s.indexHTML, err = staticFiles.ReadFile("static/index.html"); err != nil {
		return nil, err
	}
	if s.appJS, err = staticFiles.ReadFile("static/app.js"); err != nil {
		return nil, err
	}
	if s.styleCSS, err = staticFiles.ReadFile("static/style.css"); err != nil {
		return nil, err
	}
	if s.faviconICO, err = staticFiles.ReadFile("static/favicon.ico"); err != nil {
		return nil, err
	}
	return s, nil
}

// Token returns the session token (used by main to build the browser URL).
func (s *Server) Token() string { return s.token }

// Handler builds the root http.Handler with security headers and route guards.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	serveStatic := func(content []byte, contentType string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(content)
			}
		}
	}
	mux.HandleFunc("/", serveStatic(s.indexHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("/index.html", serveStatic(s.indexHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("/app.js", serveStatic(s.appJS, "text/javascript; charset=utf-8"))
	mux.HandleFunc("/style.css", serveStatic(s.styleCSS, "text/css; charset=utf-8"))
	mux.HandleFunc("/favicon.ico", serveStatic(s.faviconICO, "image/x-icon"))

	mux.Handle("/api/web/auth/state", s.guardAuthOnly(http.MethodGet, s.handleAuthState))
	mux.Handle("/api/web/login", s.guardAuthOnly(http.MethodPost, s.handleLogin))
	mux.Handle("/api/web/auth/logout", s.guard(http.MethodPost, true, s.handleLogout))
	mux.Handle("/api/web/auth/password", s.guard(http.MethodPost, true, s.handleChangePassword))
	mux.Handle("/api/web/secondary-password", s.guard(http.MethodPost, false, s.handleSecondaryPassword))
	mux.Handle("/api/web/secrets", s.guardMethods([]string{http.MethodGet, http.MethodPost}, false, s.handleSecrets))
	mux.Handle("/api/web/secrets/cleanup-env", s.guard(http.MethodPost, false, s.handleCleanupEnv))
	mux.Handle("/api/web/status", s.guard(http.MethodGet, false, s.handleStatus))
	mux.Handle("/api/web/folders", s.guard(http.MethodPost, false, s.handleFolders))
	mux.Handle("/api/web/preview", s.guard(http.MethodPost, false, s.handlePreview))
	mux.Handle("/api/web/execute", s.guard(http.MethodPost, false, s.handleExecute))
	mux.Handle("/api/web/shutdown", s.guard(http.MethodPost, true, s.handleShutdown))

	return s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only exact static paths are allowed; anything else under / falls through 404.
		switch r.URL.Path {
		case "/", "/index.html", "/app.js", "/style.css", "/favicon.ico",
			"/api/web/auth/state", "/api/web/login", "/api/web/auth/logout", "/api/web/auth/password",
			"/api/web/secondary-password", "/api/web/secrets", "/api/web/secrets/cleanup-env",
			"/api/web/status", "/api/web/folders", "/api/web/preview", "/api/web/execute", "/api/web/shutdown":
			mux.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sameOrigin(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) isShuttingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shuttingDown
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.deps.StatusFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "status provider is not configured"})
		return
	}
	st := s.deps.StatusFunc(r.Context())
	if s.auth != nil {
		if sess := sessionFromContext(r.Context()); sess != nil {
			st.MustChangePassword = sess.mustChange
		}
		if has, err := s.auth.HasSecondaryPassword(); err == nil {
			st.SecondaryPasswordSet = has
		}
	}
	writeJSON(w, http.StatusOK, st)
}

// handleSecrets serves GET (non-secret view) and POST (save encrypted secrets).
// Secret inputs are never echoed back in any response.
func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		if s.deps.SecretsGetFunc == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secrets provider is not configured"})
			return
		}
		view, err := s.deps.SecretsGetFunc(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
			return
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPost:
		if s.deps.SecretsSaveFunc == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secrets provider is not configured"})
			return
		}
		var req SecretsInput
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if msg := validateSecretsInput(&req); msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		view, err := s.deps.SecretsSaveFunc(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
			return
		}
		writeJSON(w, http.StatusOK, view)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// handleCleanupEnv removes legacy plaintext secret keys from .env after the
// user confirms; secrets already saved in SQLite remain untouched.
func (s *Server) handleCleanupEnv(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.deps.CleanupLegacyEnvFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secrets provider is not configured"})
		return
	}
	removed, err := s.deps.CleanupLegacyEnvFunc(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
		return
	}
	if removed == nil {
		removed = []string{}
	}
	writeJSON(w, http.StatusOK, CleanupEnvResponse{RemovedKeys: removed})
}

func validateSecretsInput(in *SecretsInput) string {
	in.Host = strings.TrimRight(strings.TrimSpace(in.Host), "/")
	in.GrantType = strings.TrimSpace(in.GrantType)
	in.Scope = strings.TrimSpace(in.Scope)
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.Email = strings.TrimSpace(in.Email)
	in.TargetName = strings.TrimSpace(in.TargetName)
	in.StorageMode = strings.ToLower(strings.TrimSpace(in.StorageMode))
	if in.StorageMode == "" {
		in.StorageMode = "sqlite"
	}
	if in.GrantType == "" {
		in.GrantType = "client_credentials"
	}
	if in.Scope == "" {
		in.Scope = "api"
	}
	if in.StorageMode != "sqlite" && in.StorageMode != "windows_cred" {
		return "storageMode 只能为 sqlite 或 windows_cred"
	}
	if in.Host == "" {
		return "Vaultwarden 服务地址（host）不能为空"
	}
	u, err := url.Parse(in.Host)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "Vaultwarden 服务地址须为有效的 http(s) URL"
	}
	if in.ClientID == "" {
		return "client_id 不能为空"
	}
	if in.Email == "" {
		return "账号邮箱（email）不能为空"
	}
	if !strings.Contains(in.Email, "@") {
		return "账号邮箱格式无效"
	}
	if in.StorageMode == "windows_cred" {
		if in.TargetName == "" {
			return "选择 Windows 凭据存储时必须明确填写凭据 TargetName"
		}
		if len([]rune(in.TargetName)) > 32767 || strings.ContainsAny(in.TargetName, "\x00\r\n") {
			return "凭据 TargetName 包含非法字符或过长"
		}
	} else if strings.ContainsAny(in.TargetName, "\x00\r\n") {
		return "凭据 TargetName 包含非法字符"
	}
	return ""
}

// handleFolders returns a read-only decrypted folder catalog (names + counts).
// It never issues upstream write requests.
func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.deps.FoldersFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "folder listing is not configured"})
		return
	}
	cat, err := s.deps.FoldersFunc(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
		return
	}
	if cat == nil {
		cat = &vault.FolderCatalog{}
	}
	if cat.Folders == nil {
		cat.Folders = []vault.FolderSummary{}
	}
	writeJSON(w, http.StatusOK, cat)
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.deps.PreviewFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "preview provider is not configured"})
		return
	}
	var req PreviewRequest
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Mode != "" && req.Mode != "prefix" && req.Mode != "regex" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be 'prefix' or 'regex'"})
		return
	}
	plan, err := s.deps.PreviewFunc(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
		return
	}
	if plan == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "preview returned an empty plan"})
		return
	}

	id, err := GenerateToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to allocate preview ticket"})
		return
	}
	now := s.now()
	s.mu.Lock()
	for k, entry := range s.plans {
		if now.After(entry.expiresAt) {
			if entry.plan != nil {
				entry.plan.Clear()
			}
			delete(s.plans, k)
		}
	}
	s.plans[id] = &cachedPlan{plan: plan, expiresAt: now.Add(s.ttl)}
	s.mu.Unlock()

	folders := plan.Folders
	if folders == nil {
		folders = []vault.FolderItem{}
	}
	ciphers := plan.Ciphers
	if ciphers == nil {
		ciphers = []vault.CipherItem{}
	}
	writeJSON(w, http.StatusOK, PreviewResponse{
		PreviewID:            id,
		ExpiresInSeconds:     int(s.ttl / time.Second),
		Folders:              folders,
		Ciphers:              ciphers,
		FolderCount:          len(folders),
		CipherCount:          len(ciphers),
		SkippedOrgCount:      plan.SkippedOrgCount,
		SkippedUnreadableCnt: plan.SkippedUnreadableCnt,
		FilteredTrashCount:   plan.FilteredTrashCount,
	})
}

func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.deps.ExecuteFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "execute provider is not configured"})
		return
	}
	var req ExecuteRequest
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	// Server-side hard gate: exact uppercase YES is mandatory.
	if req.ConfirmText != "YES" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirmText must be exactly 'YES'"})
		return
	}
	if req.PreviewID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "previewId is required"})
		return
	}
	// Secondary password gate runs BEFORE consuming the preview ticket so a
	// typo does not invalidate the user's reviewed plan; brute force is rate-limited.
	if !s.verifySecondaryForExecute(w, r, req.SecondaryPassword) {
		return
	}

	// Atomically consume the ticket so it can never be replayed.
	s.mu.Lock()
	entry, ok := s.plans[req.PreviewID]
	if ok {
		delete(s.plans, req.PreviewID)
	}
	s.mu.Unlock()

	if !ok || entry == nil || entry.plan == nil || s.now().After(entry.expiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "preview ticket is invalid, expired, or already used; run preview again"})
		return
	}

	res, err := s.deps.ExecuteFunc(r.Context(), entry.plan, req.Hard)
	entry.plan.Clear()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, ExecuteResponse{Result: res, Error: publicErrorMessage(err)})
		return
	}
	if res == nil {
		res = &vault.ExecResult{Hard: req.Hard}
	}
	writeJSON(w, http.StatusOK, ExecuteResponse{Result: res})
}

// handleShutdown stops the local WebUI service after flushing an acknowledgment.
// It immediately clears all cached preview plans, then invokes ShutdownFunc
// asynchronously (with a short delay so the HTTP 200 response reaches the browser
// before the listener is closed). Repeated calls are safe/idempotent.
func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if s.deps.ShutdownFunc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "shutdown is not enabled for this server instance"})
		return
	}
	s.mu.Lock()
	already := s.shuttingDown
	s.shuttingDown = true
	for k, entry := range s.plans {
		if entry != nil && entry.plan != nil {
			entry.plan.Clear()
		}
		delete(s.plans, k)
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"status": "shutting_down"})
	if !already {
		shutdown := s.deps.ShutdownFunc
		go func() {
			time.Sleep(150 * time.Millisecond)
			shutdown()
		}()
	}
}

func publicErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	const maxLen = 400
	if len(msg) > maxLen {
		msg = msg[:maxLen]
	}
	if msg == "" {
		return errors.New("operation failed").Error()
	}
	return msg
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
