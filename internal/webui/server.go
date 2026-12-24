package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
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
	Host            string `json:"host"`
	EnvLoaded       bool   `json:"envLoaded"`
	CredentialFound bool   `json:"credentialFound"`
	MaskedEmail     string `json:"maskedEmail,omitempty"`
	Message         string `json:"message,omitempty"`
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
	PreviewID   string `json:"previewId"`
	ConfirmText string `json:"confirmText"`
	Hard        bool   `json:"hard"`
}

// ExecuteResponse reports the result (or partial progress on failure).
type ExecuteResponse struct {
	Result *vault.ExecResult `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// Dependencies decouples HTTP handlers from credentials, HTTP clients and crypto.
type Dependencies struct {
	StatusFunc   func(ctx context.Context) StatusResponse
	FoldersFunc  func(ctx context.Context) (*vault.FolderCatalog, error) // optional read-only folder catalog
	PreviewFunc  func(ctx context.Context, req PreviewRequest) (*vault.DeletePlan, error)
	ExecuteFunc  func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error)
	ShutdownFunc func() // optional; enables POST /api/web/shutdown when non-nil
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

// Server serves the embedded UI and authenticated local JSON API.
type Server struct {
	token string
	deps  Dependencies
	ttl   time.Duration
	now   func() time.Time

	mu           sync.Mutex
	plans        map[string]*cachedPlan
	shuttingDown bool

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
		token: token,
		deps:  deps,
		ttl:   DefaultTicketTTL,
		now:   time.Now,
		plans: make(map[string]*cachedPlan),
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

	mux.Handle("/api/web/status", s.guard(http.MethodGet, s.handleStatus))
	mux.Handle("/api/web/folders", s.guard(http.MethodPost, s.handleFolders))
	mux.Handle("/api/web/preview", s.guard(http.MethodPost, s.handlePreview))
	mux.Handle("/api/web/execute", s.guard(http.MethodPost, s.handleExecute))
	mux.Handle("/api/web/shutdown", s.guard(http.MethodPost, s.handleShutdown))

	return s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only exact static paths are allowed; anything else under / falls through 404.
		switch r.URL.Path {
		case "/", "/index.html", "/app.js", "/style.css", "/favicon.ico", "/api/web/status", "/api/web/folders", "/api/web/preview", "/api/web/execute", "/api/web/shutdown":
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

// guard enforces session token (X-VW-Token), same-origin Origin checks and HTTP method.
func (s *Server) guard(method string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-VW-Token")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing session token"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" && !s.sameOrigin(r, origin) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
				return
			}
		}
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		next(w, r)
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
	writeJSON(w, http.StatusOK, st)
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
