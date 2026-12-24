package vault

import (
	"errors"
	"fmt"
)

// Key kinds supported for decryption.
const (
	KeyKindLegacy = 1 // AES-256-CBC + HMAC-SHA256 (64-byte key: 32 enc + 32 mac)
	KeyKindCOSE   = 2 // COSE symmetric key (XChaCha20-Poly1305, XAES-256-GCM or A256GCM)
)

// COSE algorithm identifiers (IANA A256GCM and Bitwarden private-use values).
const (
	AlgA256GCM           int64 = 3
	AlgXChaCha20Poly1305 int64 = -70000
	AlgXAES256GCM        int64 = -70010
)

const cosePaddedUTF8ContentType = "application/x.bitwarden.utf8-padded"
const cosePaddedCBORContentType = "application/x.bitwarden.cbor-padded"

// KeyMaterial holds symmetric key material in memory only.
type KeyMaterial struct {
	Kind   int
	Alg    int64
	EncKey []byte // 32-byte key (or AES enc key for legacy)
	MacKey []byte // 32-byte HMAC key for legacy kind
	KeyID  []byte // optional COSE kid bytes
}

// NewLegacyKeyMaterial wraps a 32-byte enc key and 32-byte mac key.
func NewLegacyKeyMaterial(encKey, macKey []byte) (*KeyMaterial, error) {
	if len(encKey) != 32 || len(macKey) != 32 {
		return nil, errors.New("legacy key requires 32-byte enc and 32-byte mac")
	}
	return &KeyMaterial{
		Kind:   KeyKindLegacy,
		EncKey: append([]byte(nil), encKey...),
		MacKey: append([]byte(nil), macKey...),
	}, nil
}

// Clear zeroes all key byte slices.
func (k *KeyMaterial) Clear() {
	if k == nil {
		return
	}
	clear(k.EncKey)
	clear(k.MacKey)
	clear(k.KeyID)
	k.EncKey = nil
	k.MacKey = nil
	k.KeyID = nil
}

// ParseUserKeyMaterial parses decrypted profile.key bytes:
//   - 64 bytes -> legacy AES-256-CBC-HMAC UserKey (V1)
//   - CBOR CoseKey map (typically >64 bytes) -> COSE symmetric key (V2)
func ParseUserKeyMaterial(raw []byte) (*KeyMaterial, error) {
	if len(raw) == 64 {
		return NewLegacyKeyMaterial(raw[:32], raw[32:])
	}
	// Bitwarden legacy key envelope may append 1 trailing format tag byte after
	// the CBOR CoseKey map, so parse the leading CBOR value directly and allow
	// trailing wrapper bytes. Key authenticity is still enforced by AEAD checks.
	buf := raw
	// Wrapped COSE keys are padded with PKCS#7-like bytes to exceed 64 bytes.
	if len(buf) > 65 {
		padLen := int(buf[len(buf)-1])
		if padLen >= 1 && padLen <= 64 && padLen <= len(buf)-61 {
			okPad := true
			for i := len(buf) - padLen; i < len(buf); i++ {
				if int(buf[i]) != padLen {
					okPad = false
					break
				}
			}
			if okPad {
				buf = buf[:len(buf)-padLen]
			}
		}
	}
	r := &cborReader{b: buf}
	v, err := r.readValue(0)
	if err != nil {
		return nil, fmt.Errorf("user key is neither 64-byte legacy key nor valid CBOR CoseKey: %w", err)
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, errors.New("user key CBOR value is not a map")
	}
	if kv, ok := m.getInt(1); ok { // kty label 1 must be 4 (Symmetric) if present
		if n, ok := kv.(int64); ok && n != 4 {
			return nil, fmt.Errorf("unexpected COSE kty: %d", n)
		}
	}
	algVal, ok := m.getInt(3) // alg label 3
	if !ok {
		return nil, errors.New("CoseKey missing alg header")
	}
	alg, ok := algVal.(int64)
	if !ok {
		return nil, errors.New("CoseKey alg is not an integer")
	}
	kVal, ok := m.getInt(-1) // SymmetricKeyParameter K label -1
	if !ok {
		return nil, errors.New("CoseKey missing symmetric key 'k' parameter")
	}
	kBytes, ok := kVal.([]byte)
	if !ok || len(kBytes) != 32 {
		return nil, errors.New("CoseKey 'k' must be a 32-byte byte string")
	}

	switch alg {
	case AlgXAES256GCM, AlgXChaCha20Poly1305, AlgA256GCM:
	default:
		return nil, fmt.Errorf("unsupported COSE symmetric key algorithm: %d", alg)
	}

	var keyID []byte
	if kidVal, ok := m.getInt(2); ok { // kid label 2
		if kidBytes, ok := kidVal.([]byte); ok {
			keyID = append([]byte(nil), kidBytes...)
		}
	}
	return &KeyMaterial{
		Kind:   KeyKindCOSE,
		Alg:    alg,
		EncKey: append([]byte(nil), kBytes...),
		KeyID:  keyID,
	}, nil
}
