package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SyncCipher is one cipher entry in /api/sync (legacy Name or V2 Key+Data blob).
type SyncCipher struct {
	ID             string  `json:"id"`
	FolderID       *string `json:"folderId"`
	OrganizationID *string `json:"organizationId"`
	Name           string  `json:"name"`
	Key            *string `json:"key"`
	Data           *string `json:"data"`
	DeletedDate    *string `json:"deletedDate"`
}

// SyncResp is the minimal /api/sync JSON mapping.
type SyncResp struct {
	Profile struct {
		Key                       string `json:"key"`
		MasterKeyEncryptedUserKey string `json:"masterKeyEncryptedUserKey"`
	} `json:"profile"`
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Ciphers []SyncCipher `json:"ciphers"`
}

// APIExecutor performs write operations required by a delete plan.
type APIExecutor interface {
	SoftDeleteCiphers(ctx context.Context, ids []string) error
	HardDeleteCiphers(ctx context.Context, ids []string) error
	DeleteFolder(ctx context.Context, id string) error
}

// DefaultClientVersion is sent in the Bitwarden-Client-Version header required
// by modern Vaultwarden servers (enforced minimum client version policy).
const DefaultClientVersion = "2026.12.0"

// Client talks to Vaultwarden over HTTPS using OAuth bearer tokens.
type Client struct {
	baseURL     string
	http        *http.Client
	deviceID    string
	mu          sync.RWMutex
	token       string
	tokenExpiry time.Time
}

// NewClient creates a Client. If httpClient is nil, a default 30s-timeout
// client is used.
func NewClient(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		baseURL:  strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		http:     httpClient,
		deviceID: newDeviceUUID(),
	}
}

func (c *Client) setCommonHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "vw-prune/1.0")
	req.Header.Set("Bitwarden-Client-Version", DefaultClientVersion)
}

// SetToken sets the bearer access token used for authenticated API calls.
func (c *Client) SetToken(token string) {
	c.mu.Lock()
	c.token = token
	c.tokenExpiry = time.Now().Add(50 * time.Minute)
	c.mu.Unlock()
}

// EnsureToken returns a cached non-expired token or fetches a fresh one via OAuth.
// Caching avoids hammering /identity/connect/token (which is rate-limited, HTTP 429).
func (c *Client) EnsureToken(ctx context.Context, grantType, scope, clientID, clientSecret string) (string, error) {
	c.mu.RLock()
	if c.token != "" && time.Now().Before(c.tokenExpiry) {
		t := c.token
		c.mu.RUnlock()
		return t, nil
	}
	c.mu.RUnlock()
	return c.FetchToken(ctx, grantType, scope, clientID, clientSecret)
}

func (c *Client) getToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

// FetchToken obtains an OAuth access_token from /identity/connect/token.
func (c *Client) FetchToken(ctx context.Context, grantType, scope, clientID, clientSecret string) (string, error) {
	if grantType == "" {
		grantType = "client_credentials"
	}
	form := url.Values{}
	form.Set("grant_type", grantType)
	if scope != "" {
		form.Set("scope", scope)
	}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	// Vaultwarden requires snake_case device fields on token requests; sending
	// them only via custom headers results in "device_identifier cannot be blank".
	form.Set("device_identifier", c.deviceID)
	form.Set("device_name", "vw-prune")
	form.Set("device_type", "8")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("build token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.setCommonHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request network error: %w", sanitizeNetErr(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", errors.New("decode token response failed")
	}
	if out.AccessToken == "" {
		return "", errors.New("token endpoint response missing access_token")
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	ttl -= 60 * time.Second // refresh margin before server-side expiry
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	c.mu.Lock()
	c.token = out.AccessToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.mu.Unlock()
	return out.AccessToken, nil
}

// Prelogin fetches KDF parameters for the given email.
func (c *Client) Prelogin(ctx context.Context, email string) (*PreloginResp, error) {
	body, err := json.Marshal(map[string]string{"email": email})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/identity/accounts/prelogin", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("build prelogin request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	c.setCommonHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("prelogin network error: %w", sanitizeNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("prelogin endpoint returned HTTP %d", resp.StatusCode)
	}
	var out PreloginResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, errors.New("decode prelogin response failed")
	}
	return &out, nil
}

// Sync pulls profile.key, folders and ciphers from /api/sync.
func (c *Client) Sync(ctx context.Context) (*SyncResp, error) {
	tok := c.getToken()
	if tok == "" {
		return nil, errors.New("access token is not set before sync")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/sync", nil)
	if err != nil {
		return nil, errors.New("build sync request failed")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	c.setCommonHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sync network error: %w", sanitizeNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusUnauthorized {
			c.SetToken("")
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
		}
		return nil, fmt.Errorf("sync endpoint returned HTTP %d", resp.StatusCode)
	}
	var out SyncResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out); err != nil {
		return nil, errors.New("decode sync response failed")
	}
	return &out, nil
}

// SoftDeleteCiphers moves a batch of ciphers to trash via PUT /api/ciphers/delete.
func (c *Client) SoftDeleteCiphers(ctx context.Context, ids []string) error {
	return c.postIDs(ctx, http.MethodPut, "/api/ciphers/delete", ids)
}

// HardDeleteCiphers permanently deletes a batch via DELETE /api/ciphers.
func (c *Client) HardDeleteCiphers(ctx context.Context, ids []string) error {
	return c.postIDs(ctx, http.MethodDelete, "/api/ciphers", ids)
}

// DeleteFolder deletes one folder via DELETE /api/folders/{id}.
func (c *Client) DeleteFolder(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("folder id must not be empty")
	}
	return c.doAuth(ctx, http.MethodDelete, "/api/folders/"+url.PathEscape(id), nil)
}

func (c *Client) postIDs(ctx context.Context, method, path string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	body, err := json.Marshal(map[string][]string{"ids": ids})
	if err != nil {
		return err
	}
	return c.doAuth(ctx, method, path, body)
}

func (c *Client) doAuth(ctx context.Context, method, path string, body []byte) error {
	tok := c.getToken()
	if tok == "" {
		return errors.New("access token is not set before write operation")
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return errors.New("build write request failed")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	c.setCommonHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("write request network error: %w", sanitizeNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return nil
}

// sanitizeNetErr unwraps *url.Error so URLs with embedded credentials or query
// secrets are not propagated, while keeping underlying timeout/connection info.
func sanitizeNetErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return errors.New("network transport error (connection failed or timed out)")
	}
	return errors.New("network error")
}

func newDeviceUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Non-security fallback seed (random token is not derived from device ID).
		return "00000000-0000-4000-8000-000000000001"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
