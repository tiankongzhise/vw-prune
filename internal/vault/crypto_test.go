package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// 1. HKDF verification: StretchMasterKey must use hkdf.Expand (skip Extract),
// never hkdf.New (which would run Extract with a nil/zero salt).
func TestHKDFUsesExpandNotNew(t *testing.T) {
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i)
	}

	encKey, macKey, err := StretchMasterKey(masterKey)
	if err != nil {
		t.Fatalf("StretchMasterKey failed: %v", err)
	}

	// Independent known-answer vectors computed with HMAC-SHA256(PRK, info||0x01).
	const wantEncHex = "9c5639fac602366b486253191cb7900d7d8e3a1514676b118d5803a11dd97213"
	const wantMacHex = "cce388b4ac0f05edee78d40dcbe78a7715640de75ed9ba06942fb42398d6b1f1"
	wantEnc, _ := hex.DecodeString(wantEncHex)
	wantMac, _ := hex.DecodeString(wantMacHex)
	if !bytes.Equal(encKey, wantEnc) || !bytes.Equal(macKey, wantMac) {
		t.Fatalf("HKDF-Expand vectors mismatch")
	}

	// Explicitly confirm hkdf.New (which runs Extract) would produce different keys.
	buf := make([]byte, 32)
	rNew := hkdf.New(sha256.New, masterKey, nil, []byte("enc"))
	if _, err := rNew.Read(buf); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(encKey, buf) {
		t.Fatal("StretchMasterKey matches hkdf.New (with Extract); expected pure hkdf.Expand")
	}
}

func TestDeriveMasterKeyPBKDF2AndArgon2id(t *testing.T) {
	pre := PreloginResp{Kdf: 0, KdfIterations: 1500}
	mk, err := DeriveMasterKey("pw", "  User@Example.COM ", pre)
	if err != nil {
		t.Fatal(err)
	}
	want := pbkdf2.Key([]byte("pw"), []byte("user@example.com"), 1500, 32, sha256.New)
	if !bytes.Equal(mk, want) || len(mk) != 32 {
		t.Fatal("PBKDF2 master key mismatch or email salt not normalized")
	}

	preArgon := PreloginResp{Kdf: 1, KdfIterations: 3, KdfMemory: 8, KdfParallelism: 2}
	mkArgon, err := DeriveMasterKey("pw", "user@example.com", preArgon)
	if err != nil {
		t.Fatal(err)
	}
	salt := sha256.Sum256([]byte("user@example.com"))
	wantArgon := argon2.IDKey([]byte("pw"), salt[:], 3, 8*1024, 2, 32)
	if !bytes.Equal(mkArgon, wantArgon) {
		t.Fatal("Argon2id master key mismatch (check salt=SHA256(email) and KiB conversion)")
	}

	if _, err := DeriveMasterKey("pw", "user@example.com", PreloginResp{Kdf: 99, KdfIterations: 10}); err == nil {
		t.Fatal("expected error for unsupported kdf type")
	}
}

// 2. CipherString round-trip and MAC verification: tampering any 1 byte must fail.
func TestCipherStringRoundTripAndTamper(t *testing.T) {
	key64 := make([]byte, 64)
	if _, err := rand.Read(key64); err != nil {
		t.Fatal(err)
	}
	encKey, macKey := key64[:32], key64[32:]

	cases := [][]byte{
		{},
		[]byte("a"),
		bytes.Repeat([]byte{0x41}, 15),
		bytes.Repeat([]byte{0x42}, 16),
		bytes.Repeat([]byte{0x43}, 17),
		[]byte("工作/项目A/已归档"),
	}
	for _, plain := range cases {
		cs, err := EncryptString(plain, encKey, macKey)
		if err != nil {
			t.Fatalf("EncryptString failed: %v", err)
		}
		got, err := DecryptString(cs, encKey, macKey)
		if err != nil {
			t.Fatalf("DecryptString failed for len=%d: %v", len(plain), err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("round trip mismatch for len=%d", len(plain))
		}
	}

	// Tamper with MAC: flip 1 bit in last base64-decoded byte.
	original, err := EncryptString([]byte("sensitive name"), encKey, macKey)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(original, "|")
	macBytes, _ := base64.StdEncoding.DecodeString(parts[2])
	macBytes[len(macBytes)-1] ^= 0x01
	tamperedMAC := parts[0] + "|" + parts[1] + "|" + base64.StdEncoding.EncodeToString(macBytes)
	if _, err := DecryptString(tamperedMAC, encKey, macKey); err == nil {
		t.Fatal("expected MAC tampering to fail HMAC verification")
	}

	// Tamper ciphertext: must also fail (caught by HMAC before decryption).
	ctBytes, _ := base64.StdEncoding.DecodeString(parts[1])
	ctBytes[0] ^= 0x80
	tamperedCT := parts[0] + "|" + base64.StdEncoding.EncodeToString(ctBytes) + "|" + parts[2]
	if _, err := DecryptString(tamperedCT, encKey, macKey); err == nil {
		t.Fatal("expected ciphertext tampering to fail")
	}

	// Wrong key fails.
	otherKey := make([]byte, 32)
	_, _ = rand.Read(otherKey)
	if _, err := DecryptString(original, otherKey, macKey); err == nil {
		t.Fatal("expected wrong encKey to fail")
	}

	// Type check and malformed format.
	if _, err := DecryptString("3."+strings.Split(original, ".")[1], encKey, macKey); err == nil {
		t.Fatal("expected non-type-2 cipher string to be rejected")
	}
	if _, err := DecryptString("no-dot", encKey, macKey); err == nil {
		t.Fatal("expected missing dot to be rejected")
	}
}

func TestPKCS7InvalidPaddingRejectedEvenWithValidMAC(t *testing.T) {
	encKey := make([]byte, 32)
	macKey := make([]byte, 32)
	_, _ = rand.Read(encKey)
	_, _ = rand.Read(macKey)

	makeCipherString := func(rawPlainBlock []byte) string {
		block, _ := aes.NewCipher(encKey)
		iv := make([]byte, aes.BlockSize)
		_, _ = rand.Read(iv)
		ct := make([]byte, len(rawPlainBlock))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, rawPlainBlock)
		h := hmac.New(sha256.New, macKey)
		h.Write(iv)
		h.Write(ct)
		mac := h.Sum(nil)
		return "2." + base64.StdEncoding.EncodeToString(iv) + "|" +
			base64.StdEncoding.EncodeToString(ct) + "|" + base64.StdEncoding.EncodeToString(mac)
	}

	// Case A: padLen byte = 0 (forbidden).
	badZero := make([]byte, 16)
	badZero[15] = 0x00
	if _, err := DecryptString(makeCipherString(badZero), encKey, macKey); err == nil {
		t.Fatal("expected zero padding length to be rejected")
	}

	// Case B: padLen says 4 but earlier pad bytes do not match.
	badBytes := make([]byte, 16)
	for i := range badBytes {
		badBytes[i] = 'X'
	}
	badBytes[12] = 0x01
	badBytes[13] = 0x02
	badBytes[14] = 0x04
	badBytes[15] = 0x04
	if _, err := DecryptString(makeCipherString(badBytes), encKey, macKey); err == nil {
		t.Fatal("expected inconsistent PKCS#7 pad bytes to be rejected")
	}

	// Case C: padLen = 17 (> aes.BlockSize).
	badBig := make([]byte, 32)
	badBig[31] = 17
	if _, err := DecryptString(makeCipherString(badBig), encKey, macKey); err == nil {
		t.Fatal("expected oversized padLen to be rejected")
	}
}
