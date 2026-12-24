package testutil

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/tiankongzhise/vw-prune/internal/vault"
)

// WriteAttempt records a single write request received by the fake upstream.
type WriteAttempt struct {
	Method string
	Path   string
	IDs    []string
}

// FakeVault is an in-memory Vaultwarden-like HTTP server for tests only.
// All credentials and keys are synthetic random test values.
type FakeVault struct {
	Server       *httptest.Server
	Email        string
	Password     string
	AccessToken  string
	ClientID     string
	ClientSecret string
	Prelogin     vault.PreloginResp

	mu        sync.Mutex
	userKey   []byte
	profileKV string
	folders   []map[string]any
	ciphers   []map[string]any

	writeAttempts []WriteAttempt
	tokenCalls    int
	// FailOnWriteAttempt (1-based) returns HTTP 500 on that write attempt.
	FailOnWriteAttempt int
}

// NewFakeVault starts a mock server with PBKDF2 (kdf=0) defaults by default.
func NewFakeVault() (*FakeVault, error) {
	userKey := make([]byte, 64)
	if _, err := rand.Read(userKey); err != nil {
		return nil, err
	}
	f := &FakeVault{
		Email:        "alice@example.com",
		Password:     "fake-master-password-only-for-tests",
		AccessToken:  "fake-access-token-for-tests",
		ClientID:     "fake-client-id",
		ClientSecret: "fake-client-secret-for-tests",
		Prelogin:     vault.PreloginResp{Kdf: 0, KdfIterations: 2000},
		userKey:      userKey,
	}
	if err := f.rebuildKeys(); err != nil {
		return nil, err
	}
	f.Server = httptest.NewServer(f.handler())
	return f, nil
}

// SetArgon2 configures kdf=1 with small test memory (8 MiB).
func (f *FakeVault) SetArgon2() error {
	f.Prelogin = vault.PreloginResp{Kdf: 1, KdfIterations: 2, KdfMemory: 8, KdfParallelism: 1}
	return f.rebuildKeys()
}

func (f *FakeVault) rebuildKeys() error {
	mk, err := vault.DeriveMasterKey(f.Password, f.Email, f.Prelogin)
	if err != nil {
		return err
	}
	enc, mac, err := vault.StretchMasterKey(mk)
	clear(mk)
	if err != nil {
		return err
	}
	f.profileKV, err = vault.EncryptString(f.userKey, enc, mac)
	clear(enc)
	clear(mac)
	if err != nil {
		return err
	}
	return nil
}

func (f *FakeVault) Close() { f.Server.Close() }

// AddFolder adds a folder whose name is encrypted under UserKey.
func (f *FakeVault) AddFolder(id, name string) error {
	enc, err := vault.EncryptString([]byte(name), f.userEncSlice(), f.userMacSlice())
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.folders = append(f.folders, map[string]any{"id": id, "name": enc})
	f.mu.Unlock()
	return nil
}

func (f *FakeVault) userEncSlice() []byte { return f.userKey[:32] }
func (f *FakeVault) userMacSlice() []byte { return f.userKey[32:64] }

// AddCipher adds a cipher. Pass nil folderID or orgID for unfiled/personal items.
func (f *FakeVault) AddCipher(id string, folderID, orgID *string, name string, deleted bool) error {
	enc, err := vault.EncryptString([]byte(name), f.userEncSlice(), f.userMacSlice())
	if err != nil {
		return err
	}
	var delDate any
	if deleted {
		delDate = "2026-12-01T00:00:00Z"
	}
	f.mu.Lock()
	f.ciphers = append(f.ciphers, map[string]any{
		"id": id, "folderId": folderID, "organizationId": orgID,
		"name": enc, "deletedDate": delDate,
	})
	f.mu.Unlock()
	return nil
}

// AddOrgCipherUndecryptable adds an org cipher encrypted with a random unrelated key.
func (f *FakeVault) AddOrgCipherUndecryptable(id string, folderID *string, orgID *string) error {
	bogus := make([]byte, 64)
	_, _ = rand.Read(bogus)
	enc, err := vault.EncryptString([]byte("org-secret-name"), bogus[:32], bogus[32:])
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.ciphers = append(f.ciphers, map[string]any{
		"id": id, "folderId": folderID, "organizationId": orgID,
		"name": enc, "deletedDate": nil,
	})
	f.mu.Unlock()
	return nil
}

// WriteAttempts returns a copy of all write attempts observed so far.
func (f *FakeVault) WriteAttempts() []WriteAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]WriteAttempt, len(f.writeAttempts))
	copy(out, f.writeAttempts)
	return out
}

// TokenCalls returns how many times /identity/connect/token was requested.
func (f *FakeVault) TokenCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenCalls
}

func (f *FakeVault) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("client_id") != f.ClientID || r.Form.Get("client_secret") != f.ClientSecret || r.Form.Get("device_identifier") == "" || r.Form.Get("device_name") == "" || r.Form.Get("device_type") == "" || r.Header.Get("Bitwarden-Client-Version") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.tokenCalls++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": f.AccessToken, "token_type": "Bearer", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/identity/accounts/prelogin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.Prelogin)
	})
	mux.HandleFunc("/api/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+f.AccessToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		resp := map[string]any{
			"profile": map[string]any{"key": f.profileKV},
			"folders": f.folders,
			"ciphers": f.ciphers,
		}
		if resp["folders"] == nil {
			resp["folders"] = []any{}
		}
		if resp["ciphers"] == nil {
			resp["ciphers"] = []any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	writeHandler := func(expectedMethod string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != expectedMethod {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+f.AccessToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.mu.Lock()
			var ids []string
			if strings.HasPrefix(r.URL.Path, "/api/folders/") {
				ids = []string{strings.TrimPrefix(r.URL.Path, "/api/folders/")}
			} else {
				var body struct {
					IDs []string `json:"ids"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				ids = body.IDs
			}
			f.writeAttempts = append(f.writeAttempts, WriteAttempt{Method: r.Method, Path: r.URL.Path, IDs: ids})
			attemptNo := len(f.writeAttempts)
			fail := f.FailOnWriteAttempt > 0 && attemptNo == f.FailOnWriteAttempt
			f.mu.Unlock()

			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("simulated upstream failure"))
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	mux.HandleFunc("/api/ciphers/delete", writeHandler(http.MethodPut))
	mux.HandleFunc("/api/ciphers", writeHandler(http.MethodDelete))
	mux.HandleFunc("/api/folders/", writeHandler(http.MethodDelete))

	return mux
}
