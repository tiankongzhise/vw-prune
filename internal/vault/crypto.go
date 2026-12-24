package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// PreloginResp is the KDF configuration returned by Vaultwarden prelogin.
type PreloginResp struct {
	Kdf            int `json:"kdf"`
	KdfIterations  int `json:"kdfIterations"`
	KdfMemory      int `json:"kdfMemory"`
	KdfParallelism int `json:"kdfParallelism"`
}

// DeriveMasterKey derives the 32-byte MasterKey from email + master password.
// kdf == 0 uses PBKDF2-SHA256; kdf == 1 uses Argon2id with SHA256(emailSalt) salt
// and memory expressed in KiB (pre.KdfMemory MiB * 1024).
func DeriveMasterKey(password, email string, pre PreloginResp) ([]byte, error) {
	emailSalt := strings.ToLower(strings.TrimSpace(email))
	if emailSalt == "" {
		return nil, errors.New("email must not be empty")
	}
	if pre.KdfIterations <= 0 {
		return nil, errors.New("invalid kdfIterations from prelogin")
	}
	switch pre.Kdf {
	case 0:
		return pbkdf2.Key([]byte(password), []byte(emailSalt), pre.KdfIterations, 32, sha256.New), nil
	case 1:
		if pre.KdfMemory <= 0 || pre.KdfMemory > 1<<20 {
			return nil, errors.New("invalid kdfMemory from prelogin")
		}
		if pre.KdfParallelism < 1 || pre.KdfParallelism > 255 {
			return nil, errors.New("invalid kdfParallelism from prelogin")
		}
		salt := sha256.Sum256([]byte(emailSalt))
		memKiB := uint32(pre.KdfMemory * 1024)
		return argon2.IDKey(
			[]byte(password),
			salt[:],
			uint32(pre.KdfIterations),
			memKiB,
			uint8(pre.KdfParallelism),
			32,
		), nil
	default:
		return nil, fmt.Errorf("unsupported kdf type: %d", pre.Kdf)
	}
}

// StretchMasterKey derives the 64-byte stretched key via HKDF-Expand ONLY
// (skipping HKDF-Extract by passing masterKey directly as PRK to hkdf.Expand).
func StretchMasterKey(masterKey []byte) (encKey, macKey []byte, err error) {
	if len(masterKey) != 32 {
		return nil, nil, errors.New("master key must be 32 bytes")
	}
	encKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, masterKey, []byte("enc")), encKey); err != nil {
		clear(encKey)
		return nil, nil, err
	}
	macKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, masterKey, []byte("mac")), macKey); err != nil {
		clear(encKey)
		clear(macKey)
		return nil, nil, err
	}
	return encKey, macKey, nil
}

// DecryptWithKey decrypts a CipherString using the given KeyMaterial.
// Supports type 2 (AES-CBC-HMAC with legacy key material) and type 7
// (COSE_Encrypt0 with COSE key material). Errors never echo secrets.
func DecryptWithKey(cipherStr string, key *KeyMaterial) ([]byte, error) {
	if key == nil {
		return nil, errors.New("key material is nil")
	}
	typeStr, payload, ok := strings.Cut(cipherStr, ".")
	if !ok {
		return nil, errors.New("malformed cipher string")
	}
	switch typeStr {
	case "2":
		if key.Kind != KeyKindLegacy || len(key.MacKey) == 0 {
			return nil, errors.New("type-2 cipher requires legacy AES-CBC-HMAC key material")
		}
		return DecryptString(cipherStr, key.EncKey, key.MacKey)
	case "7":
		if key.Kind != KeyKindCOSE {
			return nil, errors.New("type-7 cipher requires COSE key material")
		}
		return decryptType7(payload, key)
	default:
		return nil, errors.New("unsupported cipher string type")
	}
}

// EncryptWithKey encrypts a plaintext using KeyMaterial (type 2 for legacy keys,
// type 7 COSE_Encrypt0 for COSE keys). Mainly used by tests and mock servers.
func EncryptWithKey(plain []byte, key *KeyMaterial, padUTF8 bool) (string, error) {
	if key == nil {
		return "", errors.New("key material is nil")
	}
	switch key.Kind {
	case KeyKindLegacy:
		return EncryptString(plain, key.EncKey, key.MacKey)
	case KeyKindCOSE:
		return encryptType7(plain, key, padUTF8)
	default:
		return "", errors.New("unsupported key kind")
	}
}

// DecryptString decrypts a type-2 CipherString ("2.iv_b64|ct_b64|mac_b64").
// It verifies HMAC-SHA256 (constant time) BEFORE AES-256-CBC decryption and
// enforces strict PKCS#7 unpadding. Errors never include ciphertext or keys.
func DecryptString(cipherStr string, encKey, macKey []byte) ([]byte, error) {
	typeStr, payload, ok := strings.Cut(cipherStr, ".")
	if !ok || typeStr != "2" {
		return nil, errors.New("unsupported or malformed cipher string type")
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 3 {
		return nil, errors.New("malformed cipher string payload")
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid iv base64 encoding")
	}
	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid ciphertext base64 encoding")
	}
	mac, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid mac base64 encoding")
	}
	if len(iv) != aes.BlockSize {
		return nil, errors.New("invalid iv length")
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext length")
	}

	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(ct)
	if !hmac.Equal(h.Sum(nil), mac) {
		return nil, errors.New("message authentication failed")
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)

	out, err := unpadPKCS7(plain)
	if err != nil {
		clear(plain)
		return nil, err
	}
	clear(plain[len(out):])
	return out, nil
}

// EncryptString constructs a type-2 CipherString for tests and round-trip checks.
func EncryptString(plain, encKey, macKey []byte) (string, error) {
	if len(encKey) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", err
	}
	padded := padPKCS7(plain)
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(ct)
	mac := h.Sum(nil)

	return "2." + base64.StdEncoding.EncodeToString(iv) +
		"|" + base64.StdEncoding.EncodeToString(ct) +
		"|" + base64.StdEncoding.EncodeToString(mac), nil
}

func padPKCS7(in []byte) []byte {
	padLen := aes.BlockSize - (len(in) % aes.BlockSize)
	out := make([]byte, len(in)+padLen)
	copy(out, in)
	for i := len(in); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func unpadPKCS7(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("plaintext is empty")
	}
	padLen := int(plain[len(plain)-1])
	if padLen < 1 || padLen > aes.BlockSize || padLen > len(plain) {
		return nil, errors.New("invalid pkcs7 padding")
	}
	for i := len(plain) - padLen; i < len(plain); i++ {
		if int(plain[i]) != padLen {
			return nil, errors.New("invalid pkcs7 padding bytes")
		}
	}
	return plain[:len(plain)-padLen], nil
}
