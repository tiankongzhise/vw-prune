package vault_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
)

func buildVaultForFolders(t *testing.T, folderNames []string, cipherSetup func(fv *testutil.FakeVault, ids []string) error) (*testutil.FakeVault, *vault.DecryptedVault) {
	t.Helper()
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fv.Close)

	ids := make([]string, len(folderNames))
	for i, name := range folderNames {
		id := fmt.Sprintf("folder-%d", i)
		ids[i] = id
		if err := fv.AddFolder(id, name); err != nil {
			t.Fatal(err)
		}
	}
	if cipherSetup != nil {
		if err := cipherSetup(fv, ids); err != nil {
			t.Fatal(err)
		}
	}

	dv, err := vault.DeriveAndDecrypt(fv.Prelogin, fv.Email, fv.Password, mustSync(t, fv))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dv.Clear)
	return fv, dv
}

func mustSync(t *testing.T, fv *testutil.FakeVault) *vault.SyncResp {
	t.Helper()
	c := vault.NewClient(fv.Server.URL, fv.Server.Client())
	c.SetToken(fv.AccessToken)
	s, err := c.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func strp(s string) *string { return &s }

// 3. Cascade prefix boundary: "work" matches "work" and "work/sub" but NOT "workshop".
func TestCascadePrefixBoundary(t *testing.T) {
	_, dv := buildVaultForFolders(t,
		[]string{"work", "work/sub", "workshop", "work/deep/a", "other"},
		func(fv *testutil.FakeVault, ids []string) error {
			if err := fv.AddCipher("c0", &ids[0], nil, "in-root", false); err != nil {
				return err
			}
			if err := fv.AddCipher("c1", &ids[1], nil, "in-sub", false); err != nil {
				return err
			}
			if err := fv.AddCipher("c2", &ids[2], nil, "in-workshop", false); err != nil {
				return err
			}
			// Unfiled cipher should not match folder cascade.
			return fv.AddCipher("c3", nil, nil, "unfiled", false)
		},
	)

	plan, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "work", Mode: "prefix"})
	if err != nil {
		t.Fatal(err)
	}
	gotFolders := make([]string, 0, len(plan.Folders))
	for _, f := range plan.Folders {
		gotFolders = append(gotFolders, f.Name)
	}
	wantFolders := []string{"work", "work/deep/a", "work/sub"}
	if !reflect.DeepEqual(gotFolders, wantFolders) {
		t.Fatalf("folders mismatch: got %v want %v", gotFolders, wantFolders)
	}
	if len(plan.Ciphers) != 2 {
		t.Fatalf("expected 2 ciphers, got %d", len(plan.Ciphers))
	}
	for _, c := range plan.Ciphers {
		if c.Name == "in-workshop" || c.Name == "unfiled" {
			t.Fatalf("unexpected cipher matched: %s", c.Name)
		}
	}
}

func TestTrashFilterRegexAndOrgSkip(t *testing.T) {
	orgID := "org-1"
	_, dv := buildVaultForFolders(t,
		[]string{"work", "work/子目录", "workshop"},
		func(fv *testutil.FakeVault, ids []string) error {
			if err := fv.AddCipher("normal", &ids[1], nil, "普通条目", false); err != nil {
				return err
			}
			if err := fv.AddCipher("trash", &ids[1], nil, "回收站条目", true); err != nil {
				return err
			}
			return fv.AddOrgCipherUndecryptable("org-item", &ids[1], &orgID)
		},
	)

	// Default excludes deleted and skips undecryptable org items.
	plan, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "^work(/|$)", Mode: "regex"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Ciphers) != 1 || plan.Ciphers[0].Name != "普通条目" {
		t.Fatalf("unexpected ciphers in plan: %+v", plan.Ciphers)
	}
	if plan.FilteredTrashCount != 1 || plan.SkippedOrgCount != 1 {
		t.Fatalf("expected trash=1 orgSkipped=1, got %d / %d", plan.FilteredTrashCount, plan.SkippedOrgCount)
	}
	if len(plan.Folders) != 2 {
		t.Fatalf("regex should match work and work/子目录 but not workshop, got %d", len(plan.Folders))
	}

	// IncludeDeleted=true includes trash item, still excludes undecryptable org item.
	planAll, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "work", Mode: "prefix", IncludeDeleted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(planAll.Ciphers) != 2 || planAll.SkippedOrgCount != 1 {
		t.Fatalf("unexpected includeDeleted behavior: %+v", planAll)
	}

	if _, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "[", Mode: "regex"}); err == nil {
		t.Fatal("invalid regex must return error")
	}
	if _, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "", Mode: "prefix"}); err == nil {
		t.Fatal("empty target must return error to prevent matching everything")
	}
}

func TestWrongPasswordFailsAtProfileKeyMAC(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	_, err = vault.DeriveAndDecrypt(fv.Prelogin, fv.Email, "wrong-password", mustSync(t, fv))
	if err == nil {
		t.Fatal("wrong master password must fail profile.key decryption")
	}
}

type mockAPI struct {
	events    []string
	batches   [][]string
	failOnNth int // fail on Nth cipher batch (1-based)
	cipherN   int
}

func (m *mockAPI) SoftDeleteCiphers(ctx context.Context, ids []string) error {
	m.cipherN++
	m.events = append(m.events, fmt.Sprintf("soft:%d", len(ids)))
	cp := append([]string(nil), ids...)
	m.batches = append(m.batches, cp)
	if m.failOnNth == m.cipherN {
		return errors.New("simulated batch failure")
	}
	return nil
}

func (m *mockAPI) HardDeleteCiphers(ctx context.Context, ids []string) error {
	m.cipherN++
	m.events = append(m.events, fmt.Sprintf("hard:%d", len(ids)))
	return nil
}

func (m *mockAPI) DeleteFolder(ctx context.Context, id string) error {
	m.events = append(m.events, "folder:"+id)
	return nil
}

func TestExecutePlanBatchingAndOrder(t *testing.T) {
	plan := &vault.DeletePlan{}
	// 1001 ciphers -> batches of 500, 500, 1.
	for i := 0; i < 1001; i++ {
		plan.Ciphers = append(plan.Ciphers, vault.CipherItem{ID: fmt.Sprintf("c-%04d", i), Name: "n"})
	}
	// Intentionally unsorted input; ExecutePlan must sort by depth descending.
	plan.Folders = []vault.FolderItem{
		{ID: "f-shallow", Name: "a"},
		{ID: "f-deep", Name: "a/b/c"},
		{ID: "f-mid2", Name: "x/y"},
		{ID: "f-mid1", Name: "a/b"},
	}

	m := &mockAPI{}
	res, err := vault.ExecutePlan(context.Background(), m, plan, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.CiphersDeleted != 1001 || res.FoldersDeleted != 4 || res.Hard {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !reflect.DeepEqual([]int{len(m.batches[0]), len(m.batches[1]), len(m.batches[2])}, []int{500, 500, 1}) {
		t.Fatalf("expected batch sizes 500/500/1, got %v", m.batches)
	}
	// Verify all cipher events precede all folder events.
	lastSoftIdx := -1
	for i, ev := range m.events {
		if strings.HasPrefix(ev, "soft:") {
			lastSoftIdx = i
		}
	}
	if lastSoftIdx != 2 {
		t.Fatalf("expected first 3 events to be cipher batches, events head: %v", m.events[:5])
	}
	wantTail := []string{"folder:f-deep", "folder:f-mid1", "folder:f-mid2", "folder:f-shallow"}
	if !reflect.DeepEqual(m.events[3:], wantTail) {
		t.Fatalf("folder deletion order wrong: got %v want %v", m.events[3:], wantTail)
	}

	// Hard delete goes through HardDeleteCiphers.
	mh := &mockAPI{}
	if _, err := vault.ExecutePlan(context.Background(), mh, plan, true, nil); err != nil {
		t.Fatal(err)
	}
	if mh.events[0] != "hard:500" {
		t.Fatalf("expected hard delete call, got %s", mh.events[0])
	}
}

func TestExecutePlanStopsEarlyOnCipherFailure(t *testing.T) {
	plan := &vault.DeletePlan{}
	for i := 0; i < 1200; i++ {
		plan.Ciphers = append(plan.Ciphers, vault.CipherItem{ID: fmt.Sprintf("c%d", i)})
	}
	plan.Folders = []vault.FolderItem{{ID: "f1", Name: "a"}}
	m := &mockAPI{failOnNth: 2}
	res, err := vault.ExecutePlan(context.Background(), m, plan, false, nil)
	if err == nil {
		t.Fatal("expected error on 2nd batch failure")
	}
	if !res.StoppedEarly || res.CiphersDeleted != 500 || res.FoldersDeleted != 0 {
		t.Fatalf("unexpected partial result: %+v", res)
	}
	if len(m.events) != 2 {
		t.Fatalf("expected execution to stop after 2nd failed batch, got %d events", len(m.events))
	}
}

func TestBuildFolderCatalogCountsAndSorting(t *testing.T) {
	sF1, sF2 := "f-parent", "f-child"
	orgID := "org1"
	dv := &vault.DecryptedVault{
		Folders: []vault.FolderItem{
			{ID: sF2, Name: "work/sub", Depth: 1},
			{ID: sF1, Name: "work", Depth: 0},
			{ID: "f-z", Name: "archive", Depth: 0},
		},
		Ciphers: []vault.CipherItem{
			{ID: "c1", FolderID: &sF1, Name: "direct1", NameDecrypted: true},
			{ID: "c2", FolderID: &sF1, Name: "direct2", NameDecrypted: true},
			{ID: "c3", FolderID: &sF2, Name: "in-sub", NameDecrypted: true},
			{ID: "c4", FolderID: &sF1, Name: "in-trash", NameDecrypted: true, Deleted: true},
			{ID: "c5", FolderID: nil, Name: "unfiled", NameDecrypted: true},
			{ID: "c6", FolderID: &sF1, NameDecrypted: false, OrganizationID: &orgID},
			{ID: "c7", FolderID: &sF1, NameDecrypted: false},
		},
	}
	cat, err := vault.BuildFolderCatalog(dv)
	if err != nil {
		t.Fatal(err)
	}
	if cat.FolderCount != 3 || len(cat.Folders) != 3 {
		t.Fatalf("unexpected folder count: %+v", cat)
	}
	if cat.Folders[0].Name != "archive" || cat.Folders[1].Name != "work" || cat.Folders[2].Name != "work/sub" {
		t.Fatalf("folders not sorted by name: %+v", cat.Folders)
	}
	// "work" direct count must be 2 (not counting "in-sub" or trash/unreadable).
	if cat.Folders[1].CipherCount != 2 || cat.Folders[2].CipherCount != 1 || cat.Folders[0].CipherCount != 0 {
		t.Fatalf("unexpected direct cipher counts: %+v", cat.Folders)
	}
	if cat.TotalReadableCipherCount != 3 || cat.UnfiledCipherCount != 1 || cat.TrashFilteredCount != 1 || cat.SkippedOrgCount != 1 || cat.SkippedUnreadableCount != 1 {
		t.Fatalf("unexpected catalog totals: %+v", cat)
	}
}
