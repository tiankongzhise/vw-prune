package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// buildCOSEEncrypt0AAD builds the RFC 9052 Enc_structure AAD:
// ["Encrypt0", bstr(protected_map_bytes), bstr(external_aad="")].
func buildCOSEEncrypt0AAD(protectedMapBytes []byte) []byte {
	aad := []byte{0x83} // definite-length array(3)
	aad = append(aad, cborTextValue("Encrypt0")...)
	aad = append(aad, cborBytesValue(protectedMapBytes)...)
	aad = append(aad, 0x40) // empty byte string for external_aad
	return aad
}

// decryptType7 decrypts a type-7 EncString payload (after "7."): base64(CBOR CoseEncrypt0).
func decryptType7(payload string, key *KeyMaterial) ([]byte, error) {
	if strings.Contains(payload, "|") {
		return nil, errors.New("malformed type-7 cipher string: unexpected separator")
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, errors.New("invalid type-7 base64 encoding")
	}
	top, err := parseCBOR(raw)
	if err != nil {
		return nil, errors.New("invalid COSE_Encrypt0 CBOR")
	}
	arr, ok := top.([]any)
	if !ok || len(arr) != 3 {
		return nil, errors.New("COSE_Encrypt0 must be a 3-element array")
	}
	protBytes, ok := arr[0].([]byte)
	if !ok {
		return nil, errors.New("COSE protected header must be a byte string")
	}
	ct, ok := arr[2].([]byte)
	if !ok {
		return nil, errors.New("COSE ciphertext must be a byte string")
	}
	var protMap cborMap
	if len(protBytes) > 0 {
		pv, err := parseCBOR(protBytes)
		if err != nil {
			return nil, errors.New("invalid COSE protected header map")
		}
		protMap, _ = pv.(cborMap)
	}
	var unprotMap cborMap
	if arr[1] != nil {
		unprotMap, _ = arr[1].(cborMap)
	}

	alg := key.Alg
	if av, ok := protMap.getInt(1); ok {
		n, ok := av.(int64)
		if !ok {
			return nil, errors.New("COSE alg header is not an integer")
		}
		if key.Alg != 0 && n != key.Alg {
			return nil, errors.New("COSE message algorithm does not match key algorithm")
		}
		alg = n
	}

	// kid check (protected header label 4) when both key and header carry key IDs.
	if len(key.KeyID) > 0 {
		if kv, ok := protMap.getInt(4); ok {
			if kidBytes, ok := kv.([]byte); ok && len(kidBytes) > 0 && !bytes.Equal(kidBytes, key.KeyID) {
				return nil, errors.New("COSE message key id does not match key id")
			}
		}
	}

	// Nonce is in unprotected header label 5 (fall back to protected label 5).
	var nonce []byte
	if nv, ok := unprotMap.getInt(5); ok {
		nonce, _ = nv.([]byte)
	}
	if len(nonce) == 0 {
		if nv, ok := protMap.getInt(5); ok {
			nonce, _ = nv.([]byte)
		}
	}
	if len(nonce) == 0 {
		return nil, errors.New("COSE nonce (iv header label 5) missing")
	}

	aad := buildCOSEEncrypt0AAD(protBytes)
	var plain []byte
	switch alg {
	case AlgXAES256GCM:
		if len(nonce) != 24 {
			return nil, errors.New("XAES-256-GCM nonce must be 24 bytes")
		}
		plain, err = decryptXAES256GCM(key.EncKey, nonce, ct, aad)
	case AlgXChaCha20Poly1305:
		if len(nonce) != 24 {
			return nil, errors.New("XChaCha20-Poly1305 nonce must be 24 bytes")
		}
		var aead cipher.AEAD
		aead, err = chacha20poly1305.NewX(key.EncKey)
		if err == nil {
			plain, err = aead.Open(nil, nonce, ct, aad)
			if err != nil {
				return nil, errors.New("XChaCha20-Poly1305 authentication failed")
			}
		}
	case AlgA256GCM:
		if len(nonce) != 12 {
			return nil, errors.New("A256GCM nonce must be 12 bytes")
		}
		var block cipher.Block
		block, err = aes.NewCipher(key.EncKey)
		if err == nil {
			var gcm cipher.AEAD
			gcm, err = cipher.NewGCM(block)
			if err == nil {
				plain, err = gcm.Open(nil, nonce, ct, aad)
				if err != nil {
					return nil, errors.New("A256GCM authentication failed")
				}
			}
		}
	default:
		return nil, errors.New("unsupported COSE content algorithm")
	}
	if err != nil {
		return nil, err
	}

	if cv, ok := protMap.getInt(3); ok {
		if ctStr, ok := cv.(string); ok && ctStr == cosePaddedUTF8ContentType {
			return unpadTextBytes(plain)
		}
	}
	return plain, nil
}

func unpadTextBytes(padded []byte) ([]byte, error) {
	if len(padded) == 0 {
		return nil, errors.New("padded plaintext is empty")
	}
	padLen := int(padded[len(padded)-1])
	if padLen < 1 || padLen > len(padded) || padLen > 255 {
		return nil, errors.New("invalid text padding length")
	}
	for i := len(padded) - padLen; i < len(padded); i++ {
		if int(padded[i]) != padLen {
			return nil, errors.New("invalid text padding bytes")
		}
	}
	out := padded[:len(padded)-padLen]
	clear(padded[len(padded)-padLen:])
	return out, nil
}

// encryptType7 builds a type-7 COSE_Encrypt0 EncString. Used for roundtrip tests
// and synthetic fixtures.
func encryptType7(plain []byte, key *KeyMaterial, padUTF8 bool) (string, error) {
	if key == nil || key.Kind != KeyKindCOSE || len(key.EncKey) != 32 {
		return "", errors.New("encryptType7 requires a 32-byte COSE key")
	}
	body := append([]byte(nil), plain...)
	if padUTF8 {
		// pad_bytes to next multiple of 32 strictly greater than len, PKCS7-like 1..255 bytes.
		minLen := 32 * (1 + len(body)/32)
		padLen := minLen - len(body)
		if padLen < 1 {
			padLen = 1
		}
		if padLen > 255 {
			return "", errors.New("text padding exceeds 255 bytes")
		}
		np := make([]byte, len(body)+padLen)
		copy(np, body)
		for i := len(body); i < len(np); i++ {
			np[i] = byte(padLen)
		}
		body = np
	}

	kvs := []cborKV{
		{k: int64(1), v: key.Alg},
	}
	if padUTF8 {
		kvs = append(kvs, cborKV{k: int64(3), v: cosePaddedUTF8ContentType})
	}
	if len(key.KeyID) > 0 {
		kvs = append(kvs, cborKV{k: int64(4), v: append([]byte(nil), key.KeyID...)})
	}
	protBytes := cborMapValues(kvs)

	nonceLen := 24
	if key.Alg == AlgA256GCM {
		nonceLen = 12
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := buildCOSEEncrypt0AAD(protBytes)

	var ct []byte
	var err error
	switch key.Alg {
	case AlgXAES256GCM:
		ct, err = encryptXAES256GCM(key.EncKey, nonce, body, aad)
	case AlgXChaCha20Poly1305:
		var aead cipher.AEAD
		aead, err = chacha20poly1305.NewX(key.EncKey)
		if err == nil {
			ct = aead.Seal(nil, nonce, body, aad)
		}
	case AlgA256GCM:
		var block cipher.Block
		block, err = aes.NewCipher(key.EncKey)
		if err == nil {
			var gcm cipher.AEAD
			gcm, err = cipher.NewGCM(block)
			if err == nil {
				ct = gcm.Seal(nil, nonce, body, aad)
			}
		}
	default:
		return "", errors.New("unsupported key algorithm for encryption")
	}
	if err != nil {
		return "", err
	}

	unprot := cborMapValues([]cborKV{{k: int64(5), v: nonce}})
	msg := cborArrayValues(cborBytesValue(protBytes), unprot, cborBytesValue(ct))
	return "7." + base64.StdEncoding.EncodeToString(msg), nil
}
