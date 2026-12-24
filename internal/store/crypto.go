package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	defaultPBKDF2Iterations = 600000
	minPBKDF2Iterations     = 10000
	maxPBKDF2Iterations     = 5000000
)

var errSecretCrypto = errors.New("secret encryption/decryption failed (check VW_PRUNE_ENC_KEY in .env)")

// encryptGCM seals plaintext with AES-256-GCM using a fresh random 96-bit nonce.
// AAD binds the ciphertext to its semantic field so values cannot be swapped.
// Returns standard base64(nonce || ciphertext||tag).
func encryptGCM(key, plaintext []byte, aad string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errSecretCrypto
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errSecretCrypto
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errSecretCrypto
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, []byte(aad))
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptGCM opens a base64(nonce || ciphertext||tag) string produced by encryptGCM.
func decryptGCM(key []byte, encoded, aad string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	if len(key) != 32 {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errSecretCrypto
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		clear(raw)
		return nil, errSecretCrypto
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		clear(raw)
		return nil, errSecretCrypto
	}
	ns := gcm.NonceSize()
	if len(raw) <= ns {
		clear(raw)
		return nil, errSecretCrypto
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	clear(raw)
	if err != nil {
		return nil, errSecretCrypto
	}
	return plain, nil
}

// hashPassword produces "pbkdf2_sha256$<iter>$<salt_b64>$<dk_b64>".
// Password plaintext is never persisted.
func hashPassword(password string, iterations int) (string, error) {
	if iterations < minPBKDF2Iterations || iterations > maxPBKDF2Iterations {
		return "", errors.New("invalid PBKDF2 iteration count")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", errors.New("random salt generation failed")
	}
	dk := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	out := fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", iterations,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(dk))
	clear(salt)
	clear(dk)
	return out, nil
}

// verifyPasswordHash verifies password against a stored hash in constant time
// (after key derivation) without leaking hash or password in errors.
func verifyPasswordHash(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < minPBKDF2Iterations || iter > maxPBKDF2Iterations {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) != 32 {
		return false
	}
	dk := pbkdf2.Key([]byte(password), salt, iter, 32, sha256.New)
	defer clear(dk)
	return subtle.ConstantTimeCompare(dk, expected) == 1
}
