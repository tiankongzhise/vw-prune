package webui

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

// AuthBackend abstracts local login / secondary-password storage.
// *store.Store satisfies this interface.
type AuthBackend interface {
	VerifyLoginPassword(password string) (ok bool, mustChange bool, err error)
	ChangeLoginPassword(oldPassword, newPassword string) error
	HasSecondaryPassword() (bool, error)
	SetSecondaryPassword(oldSecondary, newSecondary string) error
	VerifySecondaryPassword(password string) (bool, error)
}

// DefaultSessionTTL is how long a WebUI login session remains valid.
const DefaultSessionTTL = 4 * time.Hour

const (
	maxAuthFailures   = 5
	authFailWindow    = time.Minute
	authLockoutPeriod = time.Minute
)

type sessionCtxKey struct{}

type authSession struct {
	token      string
	expiresAt  time.Time
	mustChange bool
}

type failTracker struct {
	windowStart time.Time
	count       int
	lockedUntil time.Time
}

// LoginRequest is the JSON body for POST /api/web/login.
type LoginRequest struct {
	Password string `json:"password"`
}

// LoginResponse returns an in-memory session token plus forced-change flag.
type LoginResponse struct {
	AuthToken            string `json:"authToken"`
	MustChangePassword   bool   `json:"mustChangePassword"`
	ExpiresInSeconds     int    `json:"expiresInSeconds"`
	SecondaryPasswordSet bool   `json:"secondaryPasswordSet"`
}

// AuthStateResponse reports login state for GET /api/web/auth/state.
type AuthStateResponse struct {
	Authenticated        bool `json:"authenticated"`
	AuthRequired         bool `json:"authRequired"`
	MustChangePassword   bool `json:"mustChangePassword"`
	SecondaryPasswordSet bool `json:"secondaryPasswordSet"`
}

// ChangePasswordRequest is the JSON body for POST /api/web/auth/password.
type ChangePasswordRequest struct {
	OldPassword string `json:"oldPassword"`
	NewPassword string `json:"newPassword"`
}

// SecondaryPasswordRequest is the JSON body for POST /api/web/secondary-password.
type SecondaryPasswordRequest struct {
	OldSecondaryPassword string `json:"oldSecondaryPassword"`
	NewSecondaryPassword string `json:"newSecondaryPassword"`
}

func sessionFromContext(ctx context.Context) *authSession {
	if v, ok := ctx.Value(sessionCtxKey{}).(*authSession); ok {
		return v
	}
	return nil
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// checkFailureLock returns true when the key is currently locked out.
// Caller must hold s.mu.
func (s *Server) checkFailureLock(tracker map[string]*failTracker, key string) bool {
	ft := tracker[key]
	if ft == nil {
		return false
	}
	now := s.now()
	if !ft.lockedUntil.IsZero() {
		if now.Before(ft.lockedUntil) {
			return true
		}
		delete(tracker, key)
		return false
	}
	if now.Sub(ft.windowStart) > authFailWindow {
		delete(tracker, key)
	}
	return false
}

// recordFailure registers a failed attempt and locks out after maxAuthFailures.
// Caller must hold s.mu.
func (s *Server) recordFailure(tracker map[string]*failTracker, key string) {
	now := s.now()
	ft := tracker[key]
	if ft == nil || now.Sub(ft.windowStart) > authFailWindow {
		ft = &failTracker{windowStart: now}
		tracker[key] = ft
	}
	ft.count++
	if ft.count >= maxAuthFailures {
		ft.lockedUntil = now.Add(authLockoutPeriod)
	}
}

func (s *Server) clearFailures(tracker map[string]*failTracker, key string) {
	s.mu.Lock()
	delete(tracker, key)
	s.mu.Unlock()
}

func (s *Server) newSession(mustChange bool) (string, error) {
	tok, err := GenerateToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, sess := range s.sessions {
		if now.After(sess.expiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessions[tok] = &authSession{
		token:      tok,
		expiresAt:  now.Add(s.sessionTTL),
		mustChange: mustChange,
	}
	return tok, nil
}

// lookupSession returns a snapshot copy of the session so callers never read
// mutable session fields without holding s.mu.
func (s *Server) lookupSession(r *http.Request) (authSession, bool) {
	tok := r.Header.Get("X-Auth-Token")
	if tok == "" {
		return authSession{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[tok]
	if sess == nil {
		return authSession{}, false
	}
	now := s.now()
	if now.After(sess.expiresAt) {
		delete(s.sessions, tok)
		return authSession{}, false
	}
	// Sliding expiration for active use.
	sess.expiresAt = now.Add(s.sessionTTL)
	return *sess, true
}

// guardAuthOnly enforces X-VW-Token, Origin and HTTP method without requiring a
// logged-in session (used by /api/web/login and /api/web/auth/state).
func (s *Server) guardAuthOnly(method string, next http.HandlerFunc) http.Handler {
	return s.guardBase(method, nil, false, false, next)
}

// guard enforces session token, Origin, method and (when auth is enabled) a
// valid login session. If allowMustChange is false, sessions flagged
// mustChange are blocked with 403 code=must_change_password.
func (s *Server) guard(method string, allowMustChange bool, next http.HandlerFunc) http.Handler {
	return s.guardBase(method, []string{method}, true, allowMustChange, next)
}

func (s *Server) guardMethods(methods []string, allowMustChange bool, next http.HandlerFunc) http.Handler {
	return s.guardBase("", methods, true, allowMustChange, next)
}

func (s *Server) guardBase(method string, methods []string, requireSession, allowMustChange bool, next http.HandlerFunc) http.Handler {
	allowed := methods
	if len(allowed) == 0 && method != "" {
		allowed = []string{method}
	}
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
		if len(allowed) > 0 {
			okMethod := false
			for _, m := range allowed {
				if r.Method == m {
					okMethod = true
					break
				}
			}
			if !okMethod {
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
		}
		if s.auth != nil && requireSession {
			sess, ok := s.lookupSession(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error": "login required",
					"code":  "login_required",
				})
				return
			}
			if sess.mustChange && !allowMustChange {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "请先修改默认登录密码后再继续操作",
					"code":  "must_change_password",
				})
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, &sess))
		}
		next(w, r)
	})
}

func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	resp := AuthStateResponse{AuthRequired: s.auth != nil}
	if s.auth == nil {
		resp.Authenticated = true
	} else if sess, ok := s.lookupSession(r); ok {
		resp.Authenticated = true
		resp.MustChangePassword = sess.mustChange
		if has, err := s.auth.HasSecondaryPassword(); err == nil {
			resp.SecondaryPasswordSet = has
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "login is not configured"})
		return
	}
	var req LoginRequest
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	key := clientKey(r)
	s.mu.Lock()
	locked := s.checkFailureLock(s.loginFails, key)
	s.mu.Unlock()
	if locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "登录失败次数过多，请稍后再试",
			"code":  "too_many_attempts",
		})
		return
	}

	ok, mustChange, err := s.auth.VerifyLoginPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password verification failed"})
		return
	}
	if !ok {
		s.mu.Lock()
		s.recordFailure(s.loginFails, key)
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "登录密码错误",
			"code":  "bad_credentials",
		})
		return
	}
	s.clearFailures(s.loginFails, key)

	tok, err := s.newSession(mustChange)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to allocate session"})
		return
	}
	hasSecondary := false
	if has, hErr := s.auth.HasSecondaryPassword(); hErr == nil {
		hasSecondary = has
	}
	writeJSON(w, http.StatusOK, LoginResponse{
		AuthToken:            tok,
		MustChangePassword:   mustChange,
		ExpiresInSeconds:     int(s.sessionTTL / time.Second),
		SecondaryPasswordSet: hasSecondary,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := r.Header.Get("X-Auth-Token"); tok != "" {
		s.mu.Lock()
		delete(s.sessions, tok)
		s.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "auth is not configured"})
		return
	}
	var req ChangePasswordRequest
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := s.auth.ChangeLoginPassword(req.OldPassword, req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
		return
	}
	// Current session is upgraded; all other sessions are revoked.
	sess := sessionFromContext(r.Context())
	s.mu.Lock()
	for tok, other := range s.sessions {
		if sess != nil && tok == sess.token {
			other.mustChange = false
			continue
		}
		delete(s.sessions, tok)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"mustChangePassword": false,
	})
}

func (s *Server) handleSecondaryPassword(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service is shutting down"})
		return
	}
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "auth is not configured"})
		return
	}
	var req SecondaryPasswordRequest
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := s.auth.SetSecondaryPassword(req.OldSecondaryPassword, req.NewSecondaryPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": publicErrorMessage(err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "secondaryPasswordSet": true})
}

// verifySecondaryForExecute checks the secondary password before any preview
// ticket is consumed. Returns true when execution may proceed; otherwise it has
// already written the HTTP error response.
func (s *Server) verifySecondaryForExecute(w http.ResponseWriter, r *http.Request, secondaryPassword string) bool {
	if s.auth == nil {
		return true
	}
	has, err := s.auth.HasSecondaryPassword()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to check secondary password"})
		return false
	}
	if !has {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "尚未设置二级密码，请先在页面「安全设置」中设置二级密码后再执行删除",
			"code":  "secondary_password_not_set",
		})
		return false
	}
	key := clientKey(r)
	s.mu.Lock()
	locked := s.checkFailureLock(s.secondaryFails, key)
	s.mu.Unlock()
	if locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "二级密码错误次数过多，请稍后再试",
			"code":  "too_many_attempts",
		})
		return false
	}
	ok, err := s.auth.VerifySecondaryPassword(secondaryPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to verify secondary password"})
		return false
	}
	if !ok {
		s.mu.Lock()
		s.recordFailure(s.secondaryFails, key)
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "二级密码错误，未执行删除",
			"code":  "bad_secondary_password",
		})
		return false
	}
	s.clearFailures(s.secondaryFails, key)
	return true
}
