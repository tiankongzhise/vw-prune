package cred

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// decodeBlob decodes a Windows CredentialBlob. Generic credentials written by
// cmdkey store UTF-16LE bytes (optionally NUL-terminated); odd-length buffers
// fall back to UTF-8 string interpretation.
func decodeBlob(blob []byte) string {
	if len(blob) == 0 {
		return ""
	}
	if len(blob)%2 != 0 {
		return string(blob)
	}
	n := len(blob) / 2
	u := make([]uint16, 0, n)
	for i := 0; i < len(blob); i += 2 {
		v := binary.LittleEndian.Uint16(blob[i : i+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	s := string(utf16.Decode(u))
	clear(u)
	return strings.TrimRight(s, "\x00")
}

// MaskEmail returns a non-sensitive hint such as "a***@example.com".
func MaskEmail(email string) string {
	email = strings.TrimSpace(email)
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" {
		return "***"
	}
	r := []rune(local)
	return string(r[0]) + "***@" + domain
}
