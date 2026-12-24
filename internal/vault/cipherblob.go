package vault

import (
	"encoding/json"
)

// sealedCipherBlob mirrors Vaultwarden's SealedCipherBlob JSON in cipher.data:
// {"format_version":1,"wrapped_cek":..., "envelope":...}
type sealedCipherBlob struct {
	FormatVersion int    `json:"format_version"`
	WrappedCEK    string `json:"wrapped_cek"`
	Envelope      string `json:"envelope"`
}

// decryptCipherName resolves a cipher's plaintext name for both legacy ciphers
// (c.Name holds a CipherString encrypted under UserKey) and modern V2 blob ciphers
// (c.Name == "", per-cipher c.Key wraps a 64-byte item key under UserKey, then
// itemKey unwraps wrapped_cek -> CEK (A256GCM), CEK opens CBOR DataEnvelope).
// Returns ok=false if name cannot be recovered (caller must exclude from deletion).
func decryptCipherName(c SyncCipher, um *KeyMaterial) (name string, ok bool) {
	if c.Name != "" {
		b, err := DecryptWithKey(c.Name, um)
		if err != nil {
			return "", false
		}
		s := string(b)
		clear(b)
		return s, true
	}
	if c.Key == nil || *c.Key == "" || c.Data == nil || *c.Data == "" || um == nil {
		return "", false
	}
	var blob sealedCipherBlob
	if err := json.Unmarshal([]byte(*c.Data), &blob); err != nil || blob.WrappedCEK == "" || blob.Envelope == "" {
		return "", false
	}
	if blob.FormatVersion != 0 && blob.FormatVersion != 1 {
		return "", false
	}

	itemKeyRaw, err := DecryptWithKey(*c.Key, um)
	if err != nil {
		return "", false
	}
	defer clear(itemKeyRaw)
	var itemKM *KeyMaterial
	if len(itemKeyRaw) == 64 {
		itemKM, _ = NewLegacyKeyMaterial(itemKeyRaw[:32], itemKeyRaw[32:])
	} else if parsed, perr := ParseUserKeyMaterial(itemKeyRaw); perr == nil {
		itemKM = parsed
	} else {
		return "", false
	}
	defer itemKM.Clear()

	cekRaw, err := DecryptWithKey(blob.WrappedCEK, itemKM)
	if err != nil {
		return "", false
	}
	defer clear(cekRaw)
	cekKM, err := ParseUserKeyMaterial(cekRaw)
	if err != nil {
		return "", false
	}
	defer cekKM.Clear()

	// Envelope is base64-encoded COSE_Encrypt0 bytes; wrap with "7." prefix for decoder.
	plainCBOR, err := DecryptWithKey("7."+blob.Envelope, cekKM)
	if err != nil {
		return "", false
	}
	defer clear(plainCBOR)

	return extractNameFromCipherBlobCBOR(plainCBOR)
}

func extractNameFromCipherBlobCBOR(buf []byte) (string, bool) {
	// Parse leading CBOR value (ignore optional trailing wrapper bytes).
	r := &cborReader{b: buf}
	v, err := r.readValue(0)
	if err != nil {
		return "", false
	}
	findIn := func(m cborMap) (string, bool) {
		if nv, ok := m.getStr("name"); ok {
			if s, ok := nv.(string); ok {
				return s, true
			}
		}
		return "", false
	}
	top, ok := v.(cborMap)
	if !ok {
		return "", false
	}
	if s, ok := findIn(top); ok {
		return s, true
	}
	if cv, ok := top.getStr("content"); ok {
		if cm, ok := cv.(cborMap); ok {
			if s, ok := findIn(cm); ok {
				return s, true
			}
		}
	}
	return "", false
}
