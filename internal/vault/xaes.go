package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// XAES-256-GCM per C2SP specification (SP 800-108r1 counter-mode KDF with AES-CMAC
// using Label="X" (0x58), 16-bit counter, no L field, Context=nonce[:12]).
// Verified against official C2SP vectors in cose_test.go.

func xaesDeriveSubkey(key32, nonce24 []byte) (subKey, subNonce []byte, err error) {
	if len(key32) != 32 || len(nonce24) != 24 {
		return nil, nil, errors.New("XAES-256-GCM requires 32-byte key and 24-byte nonce")
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, nil, err
	}

	// L = AES_K(0^16); K1 = left-shift(L) with Rb=0x87 reduction (CMAC subkey 1).
	zero := make([]byte, 16)
	L := make([]byte, 16)
	block.Encrypt(L, zero)

	K1 := make([]byte, 16)
	var carry byte
	for i := 15; i >= 0; i-- {
		K1[i] = (L[i] << 1) | carry
		carry = L[i] >> 7
	}
	if L[0]&0x80 != 0 {
		K1[15] ^= 0x87
	}

	// M1 = 0x00 || 0x01 || 0x58 || 0x00 || N[:12], M2 with 0x02.
	M1 := make([]byte, 16)
	M1[1] = 0x01
	M1[2] = 0x58
	copy(M1[4:], nonce24[:12])
	M2 := make([]byte, 16)
	M2[1] = 0x02
	M2[2] = 0x58
	copy(M2[4:], nonce24[:12])

	for i := 0; i < 16; i++ {
		M1[i] ^= K1[i]
		M2[i] ^= K1[i]
	}

	subKey = make([]byte, 32)
	block.Encrypt(subKey[:16], M1)
	block.Encrypt(subKey[16:], M2)
	subNonce = make([]byte, 12)
	copy(subNonce, nonce24[12:])
	return subKey, subNonce, nil
}

func decryptXAES256GCM(key32, nonce24, ct, aad []byte) ([]byte, error) {
	subKey, subNonce, err := xaesDeriveSubkey(key32, nonce24)
	if err != nil {
		return nil, err
	}
	defer clear(subKey)
	block, err := aes.NewCipher(subKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, subNonce, ct, aad)
	if err != nil {
		return nil, errors.New("XAES-256-GCM authentication failed")
	}
	return plain, nil
}

func encryptXAES256GCM(key32, nonce24, plain, aad []byte) ([]byte, error) {
	subKey, subNonce, err := xaesDeriveSubkey(key32, nonce24)
	if err != nil {
		return nil, err
	}
	defer clear(subKey)
	block, err := aes.NewCipher(subKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, subNonce, plain, aad), nil
}
