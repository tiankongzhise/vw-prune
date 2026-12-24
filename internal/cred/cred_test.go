package cred

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestDecodeBlobUTF16LEAndFallback(t *testing.T) {
	pw := "测试Password123"
	u := utf16.Encode([]rune(pw))
	u = append(u, 0) // NUL terminator
	buf := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	if got := decodeBlob(buf); got != pw {
		t.Fatalf("UTF-16LE decode mismatch: got %q", got)
	}

	if got := decodeBlob([]byte("abc")); got != "abc" {
		t.Fatalf("odd-length fallback mismatch: %q", got)
	}
	if got := decodeBlob(nil); got != "" {
		t.Fatalf("empty blob should decode to empty string")
	}
}

func TestMaskEmail(t *testing.T) {
	got := MaskEmail("alice@example.com")
	if got != "a***@example.com" {
		t.Fatalf("unexpected mask: %s", got)
	}
	if MaskEmail("invalid") != "***" {
		t.Fatal("email without @ should be fully masked")
	}
}
