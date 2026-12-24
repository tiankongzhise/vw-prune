package vault

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// MaxBatchSize is the maximum number of cipher IDs per upstream delete request.
const MaxBatchSize = 500

// FolderItem is a decrypted folder entry.
type FolderItem struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Depth int    `json:"depth"`
}

// CipherItem is a decrypted cipher summary (name only; other fields omitted).
type CipherItem struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	FolderID       *string `json:"folderId"`
	FolderPath     string  `json:"folderPath"`
	OrganizationID *string `json:"organizationId"`
	Deleted        bool    `json:"deleted"`
	NameDecrypted  bool    `json:"-"`
}

// DecryptedVault holds decrypted names and user keys in memory only.
type DecryptedVault struct {
	Folders []FolderItem `json:"folders"`
	Ciphers []CipherItem `json:"-"`
	userKey *KeyMaterial
}

// Clear zeroes derived key material and drops plaintext slices from memory.
func (dv *DecryptedVault) Clear() {
	if dv == nil {
		return
	}
	if dv.userKey != nil {
		dv.userKey.Clear()
		dv.userKey = nil
	}
	dv.Folders = nil
	dv.Ciphers = nil
}

// DeriveAndDecrypt derives stretched keys, decrypts profile.key into UserKey,
// and decrypts folder and personal cipher names. Organization items whose name
// cannot be decrypted with UserKey are marked NameDecrypted=false and skipped.
func DeriveAndDecrypt(pre PreloginResp, email, password string, syncResp *SyncResp) (*DecryptedVault, error) {
	if syncResp == nil {
		return nil, errors.New("sync response is nil")
	}
	keyCipher := syncResp.Profile.Key
	if keyCipher == "" {
		keyCipher = syncResp.Profile.MasterKeyEncryptedUserKey
	}
	if keyCipher == "" {
		return nil, errors.New("sync response is missing profile.key")
	}
	masterKey, err := DeriveMasterKey(password, email, pre)
	if err != nil {
		return nil, err
	}
	defer clear(masterKey)

	encKey, macKey, err := StretchMasterKey(masterKey)
	if err != nil {
		return nil, err
	}
	defer clear(encKey)
	defer clear(macKey)

	stretchedKM, err := NewLegacyKeyMaterial(encKey, macKey)
	if err != nil {
		return nil, err
	}
	defer stretchedKM.Clear()

	userKeyRaw, err := DecryptWithKey(keyCipher, stretchedKM)
	if err != nil {
		return nil, fmt.Errorf("profile.key decryption failed (wrong master password or KDF parameters): %w", err)
	}
	defer clear(userKeyRaw)

	um, err := ParseUserKeyMaterial(userKeyRaw)
	if err != nil {
		return nil, fmt.Errorf("parse decrypted user key failed: %w", err)
	}

	dv := &DecryptedVault{userKey: um}
	fail := func(err error) (*DecryptedVault, error) {
		dv.Clear()
		return nil, err
	}

	for i, f := range syncResp.Folders {
		b, err := DecryptWithKey(f.Name, um)
		if err != nil {
			return fail(fmt.Errorf("decrypt folder[%d] name failed: %w", i, err))
		}
		name := string(b)
		clear(b)
		dv.Folders = append(dv.Folders, FolderItem{ID: f.ID, Name: name, Depth: strings.Count(name, "/")})
	}

	for _, c := range syncResp.Ciphers {
		item := CipherItem{
			ID:             c.ID,
			FolderID:       c.FolderID,
			OrganizationID: c.OrganizationID,
			Deleted:        c.DeletedDate != nil,
		}
		name, ok := decryptCipherName(c, um)
		if !ok {
			// Skip items whose names cannot be decrypted (organization ciphers with
			// another key, or non-standard/malformed entries). Unnamed/unverified
			// items are NEVER added to delete plans (BuildPlan filters them out).
			item.NameDecrypted = false
			dv.Ciphers = append(dv.Ciphers, item)
			continue
		}
		item.Name = name
		item.NameDecrypted = true
		dv.Ciphers = append(dv.Ciphers, item)
	}
	return dv, nil
}

// OpenVault runs prelogin + sync against client (token must already be set) and
// returns a decrypted in-memory vault view.
func OpenVault(ctx context.Context, client *Client, email, password string) (*DecryptedVault, error) {
	pre, err := client.Prelogin(ctx, email)
	if err != nil {
		return nil, err
	}
	syncResp, err := client.Sync(ctx)
	if err != nil {
		return nil, err
	}
	return DeriveAndDecrypt(*pre, email, password, syncResp)
}

// MatchOptions selects target folders by path prefix or path regex.
type MatchOptions struct {
	Target         string `json:"target"`
	Mode           string `json:"mode"` // "prefix" (default) or "regex"
	IncludeDeleted bool   `json:"includeDeleted"`
}

// DeletePlan is a deterministic dry-run plan safe to cache server-side.
type DeletePlan struct {
	Folders              []FolderItem `json:"folders"`
	Ciphers              []CipherItem `json:"ciphers"`
	SkippedOrgCount      int          `json:"skippedOrgCount"`
	SkippedUnreadableCnt int          `json:"skippedUnreadableCount"`
	FilteredTrashCount   int          `json:"filteredTrashCount"`
}

// Clear drops plaintext references held by a plan.
func (p *DeletePlan) Clear() {
	if p == nil {
		return
	}
	p.Folders = nil
	p.Ciphers = nil
}

// BuildPlan computes the folders and ciphers that would be deleted, without
// performing any write requests.
func BuildPlan(dv *DecryptedVault, opts MatchOptions) (*DeletePlan, error) {
	if dv == nil {
		return nil, errors.New("vault is not unlocked")
	}
	mode := opts.Mode
	if mode == "" {
		mode = "prefix"
	}
	raw := strings.TrimSpace(opts.Target)
	if raw == "" {
		return nil, errors.New("target is required and must not be empty")
	}

	var re *regexp.Regexp
	target := raw
	switch mode {
	case "prefix":
		target = strings.TrimRight(raw, "/")
		if target == "" {
			return nil, errors.New("target folder path must not be root-only or empty")
		}
	case "regex":
		var err error
		re, err = regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid regular expression: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported match mode: %q (expected prefix or regex)", mode)
	}

	matchedFolderIDs := make(map[string]bool)
	folderPathByID := make(map[string]string)
	plan := &DeletePlan{}
	for _, f := range dv.Folders {
		var matched bool
		if mode == "prefix" {
			matched = f.Name == target || strings.HasPrefix(f.Name, target+"/")
		} else {
			matched = re.MatchString(f.Name)
		}
		if matched {
			matchedFolderIDs[f.ID] = true
			folderPathByID[f.ID] = f.Name
			plan.Folders = append(plan.Folders, f)
		}
	}

	for _, c := range dv.Ciphers {
		if c.FolderID == nil || !matchedFolderIDs[*c.FolderID] {
			continue
		}
		if c.Deleted && !opts.IncludeDeleted {
			plan.FilteredTrashCount++
			continue
		}
		if !c.NameDecrypted {
			if c.OrganizationID != nil {
				plan.SkippedOrgCount++
			} else {
				plan.SkippedUnreadableCnt++
			}
			continue
		}
		c.FolderPath = folderPathByID[*c.FolderID]
		plan.Ciphers = append(plan.Ciphers, c)
	}

	sort.Slice(plan.Folders, func(i, j int) bool {
		return plan.Folders[i].Name < plan.Folders[j].Name
	})
	sort.Slice(plan.Ciphers, func(i, j int) bool {
		a, b := plan.Ciphers[i], plan.Ciphers[j]
		if a.FolderPath != b.FolderPath {
			return a.FolderPath < b.FolderPath
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	return plan, nil
}

// FolderSummary is one decrypted folder with its direct (non-cascaded) item count.
type FolderSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Depth       int    `json:"depth"`
	CipherCount int    `json:"cipherCount"` // readable, non-trash ciphers directly in this folder
}

// FolderCatalog is a read-only overview of personal folders for browsing in
// CLI (--list-folders) or WebUI (/api/web/folders). Contains names and counts only.
type FolderCatalog struct {
	Folders                  []FolderSummary `json:"folders"`
	FolderCount              int             `json:"folderCount"`
	TotalReadableCipherCount int             `json:"totalReadableCipherCount"` // sum of CipherCount across folders
	UnfiledCipherCount       int             `json:"unfiledCipherCount"`       // readable non-trash ciphers without a folder
	SkippedOrgCount          int             `json:"skippedOrgCount"`          // unreadable org ciphers (trash excluded)
	SkippedUnreadableCount   int             `json:"skippedUnreadableCount"`   // unreadable personal ciphers (trash excluded)
	TrashFilteredCount       int             `json:"trashFilteredCount"`       // ciphers in trash (excluded from counts)
}

// BuildFolderCatalog builds a sorted read-only folder overview from a decrypted
// vault. Like deletion plans, trash items and undecryptable names are excluded
// from item counts by default (and reported separately).
func BuildFolderCatalog(dv *DecryptedVault) (*FolderCatalog, error) {
	if dv == nil {
		return nil, errors.New("vault is not unlocked")
	}
	knownFolders := make(map[string]bool, len(dv.Folders))
	for _, f := range dv.Folders {
		knownFolders[f.ID] = true
	}

	counts := make(map[string]int, len(dv.Folders))
	cat := &FolderCatalog{Folders: make([]FolderSummary, 0, len(dv.Folders))}
	for _, c := range dv.Ciphers {
		if c.Deleted {
			cat.TrashFilteredCount++
			continue
		}
		if !c.NameDecrypted {
			if c.OrganizationID != nil {
				cat.SkippedOrgCount++
			} else {
				cat.SkippedUnreadableCount++
			}
			continue
		}
		if c.FolderID == nil {
			cat.UnfiledCipherCount++
			continue
		}
		if knownFolders[*c.FolderID] {
			counts[*c.FolderID]++
			cat.TotalReadableCipherCount++
		}
	}

	for _, f := range dv.Folders {
		cat.Folders = append(cat.Folders, FolderSummary{
			ID:          f.ID,
			Name:        f.Name,
			Depth:       f.Depth,
			CipherCount: counts[f.ID],
		})
	}
	sort.Slice(cat.Folders, func(i, j int) bool {
		return cat.Folders[i].Name < cat.Folders[j].Name
	})
	cat.FolderCount = len(cat.Folders)
	return cat, nil
}

// ExecResult summarizes how far execution got (including partial failures).
type ExecResult struct {
	CiphersDeleted int  `json:"ciphersDeleted"`
	FoldersDeleted int  `json:"foldersDeleted"`
	Hard           bool `json:"hard"`
	StoppedEarly   bool `json:"stoppedEarly"`
}

// ExecutePlan deletes ciphers first (in batches of at most MaxBatchSize), then
// folders sorted by path depth descending. It stops immediately on first error.
func ExecutePlan(ctx context.Context, api APIExecutor, plan *DeletePlan, hard bool, onProgress func(stage string, done, total int)) (*ExecResult, error) {
	if plan == nil {
		return nil, errors.New("delete plan is nil")
	}
	res := &ExecResult{Hard: hard}
	ids := make([]string, 0, len(plan.Ciphers))
	for _, c := range plan.Ciphers {
		ids = append(ids, c.ID)
	}

	totalC := len(ids)
	for start := 0; start < totalC; start += MaxBatchSize {
		end := start + MaxBatchSize
		if end > totalC {
			end = totalC
		}
		batch := ids[start:end]
		var err error
		if hard {
			err = api.HardDeleteCiphers(ctx, batch)
		} else {
			err = api.SoftDeleteCiphers(ctx, batch)
		}
		if err != nil {
			res.StoppedEarly = true
			return res, fmt.Errorf("cipher batch [%d:%d] failed: %w", start, end, err)
		}
		res.CiphersDeleted += len(batch)
		if onProgress != nil {
			onProgress("ciphers", res.CiphersDeleted, totalC)
		}
	}

	folders := make([]FolderItem, len(plan.Folders))
	copy(folders, plan.Folders)
	sort.Slice(folders, func(i, j int) bool {
		di := strings.Count(folders[i].Name, "/")
		dj := strings.Count(folders[j].Name, "/")
		if di != dj {
			return di > dj
		}
		return folders[i].Name < folders[j].Name
	})
	totalF := len(folders)
	for i, f := range folders {
		if err := api.DeleteFolder(ctx, f.ID); err != nil {
			res.StoppedEarly = true
			return res, fmt.Errorf("folder deletion failed after %d folders: %w", res.FoldersDeleted, err)
		}
		res.FoldersDeleted++
		if onProgress != nil {
			onProgress("folders", i+1, totalF)
		}
	}
	return res, nil
}
