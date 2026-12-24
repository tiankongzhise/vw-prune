package vault_test

import (
	"context"
	"strings"
	"testing"

	"github.com/tiankongzhise/vw-prune/internal/testutil"
	"github.com/tiankongzhise/vw-prune/internal/vault"
)

func TestEndToEndAgainstFakeVaultwarden(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()

	f1, f2 := "f1", "f2"
	_ = fv.AddFolder(f1, "工作")
	_ = fv.AddFolder(f2, "工作/项目A")
	_ = fv.AddCipher("c1", &f1, nil, "密码A", false)
	_ = fv.AddCipher("c2", &f2, nil, "密码B", false)

	ctx := context.Background()
	client := vault.NewClient(fv.Server.URL+"/", fv.Server.Client())
	tok, err := client.FetchToken(ctx, "client_credentials", "api", fv.ClientID, fv.ClientSecret)
	if err != nil || tok != fv.AccessToken {
		t.Fatalf("FetchToken failed: tok=%s err=%v", tok, err)
	}

	dv, err := vault.OpenVault(ctx, client, fv.Email, fv.Password)
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	defer dv.Clear()
	if len(dv.Folders) != 2 || dv.Folders[0].Name != "工作" {
		t.Fatalf("unexpected decrypted folders: %+v", dv.Folders)
	}
	if len(dv.Ciphers) != 2 || dv.Ciphers[1].Name != "密码B" {
		t.Fatalf("unexpected decrypted ciphers: %+v", dv.Ciphers)
	}

	plan, err := vault.BuildPlan(dv, vault.MatchOptions{Target: "工作"})
	if err != nil {
		t.Fatal(err)
	}
	// Preview made zero write attempts.
	if len(fv.WriteAttempts()) != 0 {
		t.Fatalf("expected 0 upstream writes before execute, got %d", len(fv.WriteAttempts()))
	}

	res, err := vault.ExecutePlan(ctx, client, plan, false, nil)
	if err != nil || res.CiphersDeleted != 2 || res.FoldersDeleted != 2 {
		t.Fatalf("ExecutePlan failed: res=%+v err=%v", res, err)
	}
	attempts := fv.WriteAttempts()
	if len(attempts) != 3 {
		t.Fatalf("expected 2 cipher batches? no, 1 batch + 2 folders = 3 requests, got %d", len(attempts))
	}
	if attempts[0].Method != "PUT" || attempts[0].Path != "/api/ciphers/delete" || len(attempts[0].IDs) != 2 {
		t.Fatalf("unexpected first write request: %+v", attempts[0])
	}
	// Folders must be deleted child first (工作/项目A then 工作).
	if !strings.HasSuffix(attempts[1].Path, f2) || !strings.HasSuffix(attempts[2].Path, f1) {
		t.Fatalf("folder deletion order not deepest-first: %+v", attempts)
	}
}

func TestArgon2idEndToEndAndSanitizedErrors(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()
	if err := fv.SetArgon2(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	client := vault.NewClient(fv.Server.URL, fv.Server.Client())
	if _, err := client.FetchToken(ctx, "client_credentials", "api", fv.ClientID, fv.ClientSecret); err != nil {
		t.Fatal(err)
	}
	dv, err := vault.OpenVault(ctx, client, fv.Email, fv.Password)
	if err != nil {
		t.Fatalf("Argon2id OpenVault failed: %v", err)
	}
	dv.Clear()

	// Wrong OAuth client_secret -> 401 from fake server, error must NOT contain secret.
	_, err = client.FetchToken(ctx, "client_credentials", "api", fv.ClientID, "wrong-secret-xyz")
	if err == nil {
		t.Fatal("expected 401 for wrong client_secret")
	}
	if strings.Contains(err.Error(), "wrong-secret-xyz") || strings.Contains(err.Error(), fv.ClientSecret) {
		t.Fatalf("client_secret leaked in error message: %v", err)
	}

	// Failed hard delete error must not leak access token.
	f1 := "f1"
	_ = fv.AddFolder(f1, "a")
	_ = fv.AddCipher("c1", &f1, nil, "x", false)
	dv2, err := vault.OpenVault(ctx, client, fv.Email, fv.Password)
	if err != nil {
		t.Fatal(err)
	}
	defer dv2.Clear()
	plan, _ := vault.BuildPlan(dv2, vault.MatchOptions{Target: "a"})
	fv.FailOnWriteAttempt = 1
	_, err = vault.ExecutePlan(ctx, client, plan, true, nil)
	if err == nil {
		t.Fatal("expected upstream 500 failure")
	}
	if strings.Contains(err.Error(), fv.AccessToken) || strings.Contains(err.Error(), fv.ClientSecret) {
		t.Fatalf("token/secret leaked in error message: %v", err)
	}
}

func TestEnsureTokenCachesTokenUntilExpiry(t *testing.T) {
	fv, err := testutil.NewFakeVault()
	if err != nil {
		t.Fatal(err)
	}
	defer fv.Close()

	ctx := context.Background()
	client := vault.NewClient(fv.Server.URL, nil)
	for i := 0; i < 5; i++ {
		tok, err := client.EnsureToken(ctx, "client_credentials", "api", fv.ClientID, fv.ClientSecret)
		if err != nil {
			t.Fatalf("EnsureToken call %d failed: %v", i, err)
		}
		if tok != fv.AccessToken {
			t.Fatalf("unexpected token on call %d", i)
		}
	}
	if calls := fv.TokenCalls(); calls != 1 {
		t.Fatalf("expected 1 upstream token request due to caching, got %d", calls)
	}
}
