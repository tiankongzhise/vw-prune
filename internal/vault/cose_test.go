package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	return b
}

func TestXAES256GCMOfficialC2SPVectors(t *testing.T) {
	cases := []struct {
		name  string
		key   []byte
		nonce string
		aad   string
		plain string
		ctHex string
	}{
		{
			name:  "c2sp empty aad",
			key:   bytes.Repeat([]byte{1}, 32),
			nonce: "ABCDEFGHIJKLMNOPQRSTUVWX",
			aad:   "",
			plain: "XAES-256-GCM",
			ctHex: "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
		},
		{
			name:  "c2sp with aad",
			key:   bytes.Repeat([]byte{3}, 32),
			nonce: "ABCDEFGHIJKLMNOPQRSTUVWX",
			aad:   "c2sp.org/XAES-256-GCM",
			plain: "XAES-256-GCM",
			ctHex: "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := []byte(tc.nonce)
			wantCT, err := hex.DecodeString(tc.ctHex)
			if err != nil {
				t.Fatal(err)
			}
			gotCT, err := encryptXAES256GCM(tc.key, nonce, []byte(tc.plain), []byte(tc.aad))
			if err != nil {
				t.Fatalf("encrypt failed: %v", err)
			}
			if !bytes.Equal(gotCT, wantCT) {
				t.Fatalf("XAES-256-GCM ciphertext mismatch with official C2SP vector")
			}
			gotPT, err := decryptXAES256GCM(tc.key, nonce, wantCT, []byte(tc.aad))
			if err != nil || string(gotPT) != tc.plain {
				t.Fatalf("decrypt failed: %v", err)
			}
			// Tampered AAD must fail authentication.
			if _, err := decryptXAES256GCM(tc.key, nonce, wantCT, []byte(tc.aad+"!")); err == nil {
				t.Fatal("expected failure with wrong AAD")
			}
		})
	}
}

func makeCOSEKey(t *testing.T, alg int64, withKID bool) (*KeyMaterial, []byte) {
	t.Helper()
	k := randBytes(t, 32)
	var kid []byte
	if withKID {
		kid = randBytes(t, 16)
	}
	kvs := []cborKV{
		{k: int64(1), v: int64(4)}, // kty = Symmetric
		{k: int64(3), v: alg},
		{k: int64(-1), v: k},
	}
	if len(kid) > 0 {
		kvs = append(kvs, cborKV{k: int64(2), v: kid})
	}
	cb := cborMapValues(kvs)
	km := &KeyMaterial{Kind: KeyKindCOSE, Alg: alg, EncKey: append([]byte(nil), k...), KeyID: kid}
	return km, cb
}

func TestType7RoundTripAllAlgorithms(t *testing.T) {
	for _, alg := range []int64{AlgXAES256GCM, AlgXChaCha20Poly1305, AlgA256GCM} {
		for _, padUTF8 := range []bool{false, true} {
			km, _ := makeCOSEKey(t, alg, true)
			plain := []byte("work/subfolder-中文-secret")
			enc, err := encryptType7(plain, km, padUTF8)
			if err != nil {
				t.Fatalf("alg=%d encrypt failed: %v", alg, err)
			}
			if !strings.HasPrefix(enc, "7.") || strings.Contains(enc[2:], "|") {
				t.Fatalf("unexpected type-7 format: %q", enc[:min(16, len(enc))])
			}
			got, err := DecryptWithKey(enc, km)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("alg=%d pad=%v roundtrip mismatch: err=%v got=%q", alg, padUTF8, err, string(got))
			}

			// Wrong key must fail authentication.
			other := &KeyMaterial{Kind: KeyKindCOSE, Alg: alg, EncKey: randBytes(t, 32)}
			if _, err := DecryptWithKey(enc, other); err == nil {
				t.Fatalf("alg=%d decrypted with wrong key without error", alg)
			}

			// Tampered ciphertext must fail.
			raw, _ := base64.StdEncoding.DecodeString(enc[2:])
			raw[len(raw)-1] ^= 0x01
			tampered := "7." + base64.StdEncoding.EncodeToString(raw)
			if _, err := DecryptWithKey(tampered, km); err == nil {
				t.Fatalf("alg=%d decrypted tampered ciphertext without error", alg)
			}

			// Different kid in header must be rejected.
			if len(km.KeyID) > 0 {
				otherKID := &KeyMaterial{Kind: KeyKindCOSE, Alg: alg, EncKey: km.EncKey, KeyID: randBytes(t, 16)}
				if _, err := DecryptWithKey(enc, otherKID); err == nil {
					t.Fatalf("alg=%d accepted mismatched kid", alg)
				}
			}
		}
	}

	// Cross-kind misuse must fail cleanly.
	legacy, _ := NewLegacyKeyMaterial(make([]byte, 32), make([]byte, 32))
	km, _ := makeCOSEKey(t, AlgXAES256GCM, false)
	t7, _ := encryptType7([]byte("x"), km, false)
	if _, err := DecryptWithKey(t7, legacy); err == nil {
		t.Fatal("type-7 cipher decrypted with legacy key")
	}
	t2, _ := EncryptString([]byte("x"), make([]byte, 32), make([]byte, 32))
	if _, err := DecryptWithKey(t2, km); err == nil {
		t.Fatal("type-2 cipher decrypted with COSE key")
	}
}

func TestParseUserKeyMaterialVariants(t *testing.T) {
	legacyRaw := randBytes(t, 64)
	lk, err := ParseUserKeyMaterial(legacyRaw)
	if err != nil || lk.Kind != KeyKindLegacy {
		t.Fatalf("legacy user key parse failed: %v", err)
	}
	lk.Clear()

	for _, alg := range []int64{AlgXAES256GCM, AlgXChaCha20Poly1305, AlgA256GCM} {
		km, cb := makeCOSEKey(t, alg, true)
		parsed, err := ParseUserKeyMaterial(cb)
		if err != nil || parsed.Kind != KeyKindCOSE || parsed.Alg != alg || !bytes.Equal(parsed.EncKey, km.EncKey) {
			t.Fatalf("unpadded CoseKey parse failed (alg=%d): %v", alg, err)
		}

		// PKCS#7-like padding up to >64 bytes.
		padLen := 70 - len(cb)
		if padLen < 1 {
			padLen = 4
		}
		padded := append(append([]byte(nil), cb...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
		parsedPadded, err := ParseUserKeyMaterial(padded)
		if err != nil || !bytes.Equal(parsedPadded.EncKey, km.EncKey) || !bytes.Equal(parsedPadded.KeyID, km.KeyID) {
			t.Fatalf("padded CoseKey parse failed (alg=%d): %v", alg, err)
		}
	}

	// Unsupported algorithm must be rejected.
	badAlg := cborMapValues([]cborKV{
		{k: int64(1), v: int64(4)},
		{k: int64(3), v: int64(-99999)},
		{k: int64(-1), v: randBytes(t, 32)},
	})
	if _, err := ParseUserKeyMaterial(badAlg); err == nil {
		t.Fatal("unsupported COSE alg accepted")
	}
	if _, err := ParseUserKeyMaterial([]byte{0x01, 0x02, 0x03}); err == nil {
		t.Fatal("garbage user key bytes accepted")
	}
}

func buildV2SealedCipher(t *testing.T, id string, folderID *string, orgID *string, name string, um *KeyMaterial, nestedContent bool) SyncCipher {
	t.Helper()
	// Per-cipher 64-byte legacy item key wrapped under COSE UserKey (Type 7).
	itemRaw := randBytes(t, 64)
	itemKM, err := NewLegacyKeyMaterial(itemRaw[:32], itemRaw[32:])
	if err != nil {
		t.Fatal(err)
	}
	defer itemKM.Clear()
	cipherKeyStr, err := EncryptWithKey(itemRaw, um, false)
	if err != nil {
		t.Fatal(err)
	}

	// Per-blob CEK: COSE A256GCM symmetric key serialized as CoseKey CBOR + PKCS7 pad.
	cekKey := randBytes(t, 32)
	cekCBOR := cborMapValues([]cborKV{
		{k: int64(1), v: int64(4)},
		{k: int64(3), v: AlgA256GCM},
		{k: int64(-1), v: cekKey},
	})
	padLen := 4
	cekRaw := append(append([]byte(nil), cekCBOR...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	wrappedCEK, err := EncryptWithKey(cekRaw, itemKM, false)
	if err != nil {
		t.Fatal(err)
	}

	// Envelope: CBOR CipherBlob containing "name" (top-level or inside "content").
	cekKM, err := ParseUserKeyMaterial(cekCBOR)
	if err != nil {
		t.Fatal(err)
	}
	nameVal := cborTextValue(name)
	var envMap []cborKV
	if nestedContent {
		contentMap := cborMapValues([]cborKV{{k: "name", v: name}})
		envMap = append(envMap, cborKV{k: "content", v: rawCBORValue{contentMap}})
	} else {
		envMap = append(envMap, cborKV{k: "name", v: rawCBORValue{nameVal}})
	}
	// Build map manually to allow arbitrary nested CBOR values.
	rawEnv := buildRawCBORMap(envMap)
	envEnc, err := encryptType7(rawEnv, cekKM, true)
	if err != nil {
		t.Fatal(err)
	}
	envB64 := strings.TrimPrefix(envEnc, "7.")

	blobJSON, _ := json.Marshal(map[string]any{
		"format_version": 1,
		"wrapped_cek":    wrappedCEK,
		"envelope":       envB64,
	})
	ds := string(blobJSON)
	return SyncCipher{
		ID:             id,
		FolderID:       folderID,
		OrganizationID: orgID,
		Name:           "",
		Key:            &cipherKeyStr,
		Data:           &ds,
	}
}

// rawCBORValue wraps pre-encoded CBOR bytes for cborMapValues support below.
type rawCBORValue struct{ b []byte }

func buildRawCBORMap(kvs []cborKV) []byte {
	out := cborHeadBytes(5, uint64(len(kvs)))
	for _, kv := range kvs {
		switch k := kv.k.(type) {
		case string:
			out = append(out, cborTextValue(k)...)
		case int64:
			out = append(out, cborIntBytes(k)...)
		}
		switch v := kv.v.(type) {
		case rawCBORValue:
			out = append(out, v.b...)
		default:
			one := cborMapValues([]cborKV{{k: int64(0), v: v}})
			// Skip head (map(1) is 0xA1) and key (0x00).
			out = append(out, one[2:]...)
		}
	}
	return out
}

func TestDeriveAndDecryptCOSEAndV2CipherBlob(t *testing.T) {
	email := "v2user@example.com"
	password := "correct horse battery staple"
	pre := PreloginResp{Kdf: 0, KdfIterations: 2000}

	// V2 COSE user key (XAES-256-GCM) padded to >64 bytes and encrypted under stretched master key.
	um, umCBOR := makeCOSEKey(t, AlgXAES256GCM, true)
	padLen := 69 - len(umCBOR)
	if padLen < 1 {
		padLen = 1
	}
	paddedUserKey := append(append([]byte(nil), umCBOR...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)

	mk, err := DeriveMasterKey(password, email, pre)
	if err != nil {
		t.Fatal(err)
	}
	encK, macK, err := StretchMasterKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	profileKeyCipher, err := EncryptString(paddedUserKey, encK, macK)
	if err != nil {
		t.Fatal(err)
	}

	f1, f2 := "fld-work", "fld-sub"
	f1Name, _ := EncryptWithKey([]byte("work"), um, true)
	f2Name, _ := EncryptWithKey([]byte("work/sub"), um, true)

	// Direct type-7 cipher name (non-blob) and V2 blob ciphers.
	directName, _ := EncryptWithKey([]byte("direct-item"), um, true)
	c1 := buildV2SealedCipher(t, "c-v2-1", &f1, nil, "sealed-item-alpha", um, false)
	c2 := buildV2SealedCipher(t, "c-v2-2", &f2, nil, "sealed-item-beta", um, true)

	// Undecryptable personal blob cipher (corrupted wrapped_cek) and org cipher.
	badData := `{"format_version":1,"wrapped_cek":"2.invalid|invalid|invalid","envelope":"AAAA"}`
	orgID := "org-1"
	badCipher := SyncCipher{ID: "c-bad", FolderID: &f1, Name: "", Key: c1.Key, Data: &badData}
	orgCipher := SyncCipher{ID: "c-org", FolderID: &f1, OrganizationID: &orgID, Name: "", Key: c1.Key, Data: &badData}

	syncResp := &SyncResp{Ciphers: []SyncCipher{
		{ID: "c-direct", FolderID: &f1, Name: directName},
		c1, c2, badCipher, orgCipher,
	}}
	syncResp.Profile.Key = profileKeyCipher
	syncResp.Folders = append(syncResp.Folders,
		struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}{ID: f1, Name: f1Name},
		struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}{ID: f2, Name: f2Name},
	)

	dv, err := DeriveAndDecrypt(pre, email, password, syncResp)
	if err != nil {
		t.Fatalf("DeriveAndDecrypt failed: %v", err)
	}
	defer dv.Clear()

	if len(dv.Folders) != 2 || dv.Folders[0].Name != "work" || dv.Folders[1].Name != "work/sub" {
		t.Fatalf("unexpected decrypted folders: %+v", dv.Folders)
	}
	nameByID := map[string]CipherItem{}
	for _, c := range dv.Ciphers {
		nameByID[c.ID] = c
	}
	for id, want := range map[string]string{
		"c-direct": "direct-item",
		"c-v2-1":   "sealed-item-alpha",
		"c-v2-2":   "sealed-item-beta",
	} {
		got := nameByID[id]
		if !got.NameDecrypted || got.Name != want {
			t.Fatalf("cipher %s expected decrypted name %q, got %+v", id, want, got)
		}
	}
	if nameByID["c-bad"].NameDecrypted || nameByID["c-org"].NameDecrypted {
		t.Fatal("unreadable ciphers must have NameDecrypted=false")
	}

	// BuildPlan must NEVER include undecryptable names and must report counters.
	plan, err := BuildPlan(dv, MatchOptions{Target: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Ciphers) != 3 || len(plan.Folders) != 2 {
		t.Fatalf("unexpected plan size: ciphers=%d folders=%d", len(plan.Ciphers), len(plan.Folders))
	}
	if plan.SkippedUnreadableCnt != 1 || plan.SkippedOrgCount != 1 {
		t.Fatalf("unexpected skipped counters: unreadable=%d org=%d", plan.SkippedUnreadableCnt, plan.SkippedOrgCount)
	}
	for _, c := range plan.Ciphers {
		if c.ID == "c-bad" || c.ID == "c-org" {
			t.Fatalf("unreadable cipher %s leaked into delete plan", c.ID)
		}
	}
}
