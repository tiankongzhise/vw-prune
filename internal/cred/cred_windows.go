//go:build windows

package cred

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// credentialW mirrors Windows CREDENTIALW from winbase.h.
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

const (
	credTypeGeneric          = 1
	credPersistLocalMachine  = 2
	maxCredentialBlobBytes   = 5 * 512 // CRED_MAX_CREDENTIAL_BLOB_SIZE (2560)
	maxCredentialTargetChars = 32767
)

// WriteGeneric writes a Generic Credential to Windows Credential Manager using
// CredWriteW. The secret bytes are encoded as UTF-16LE (matching cmdkey) so that
// both ReadGeneric and `cmdkey` compatible readers decode it identically.
// The caller remains responsible for clearing secret after use.
func WriteGeneric(target, username string, secret []byte) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("credential target name is required")
	}
	if strings.ContainsRune(target, 0) || len([]rune(target)) > maxCredentialTargetChars {
		return fmt.Errorf("invalid credential target name")
	}
	if strings.ContainsRune(username, 0) {
		return fmt.Errorf("invalid credential username")
	}
	if len(secret) == 0 {
		return fmt.Errorf("credential secret is empty")
	}

	// Encode UTF-16LE without trailing NUL (decodeBlob tolerates either).
	u16 := utf16.Encode([]rune(string(secret)))
	blob := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(blob[i*2:], v)
	}
	clear(u16)
	defer clear(blob)
	if len(blob) == 0 || len(blob) > maxCredentialBlobBytes {
		return fmt.Errorf("credential secret exceeds Windows Credential Manager blob size limit (2560 bytes)")
	}

	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	credWrite := advapi32.NewProc("CredWriteW")

	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("encode credential target failed")
	}
	userPtr, err := syscall.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("encode credential username failed")
	}

	c := credentialW{
		Type:               credTypeGeneric,
		TargetName:         targetPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           userPtr,
	}
	r1, _, callErr := credWrite.Call(uintptr(unsafe.Pointer(&c)), 0)
	runtime.KeepAlive(targetPtr)
	runtime.KeepAlive(userPtr)
	if r1 == 0 {
		return fmt.Errorf("CredWriteW failed: %v", callErr)
	}
	return nil
}

// ReadGeneric reads a Generic Credential from Windows Credential Manager.
// Returns UserName (email) and the decoded secret bytes (master password).
// The caller owns the returned secret slice and must clear() it after use.
func ReadGeneric(target string) (username string, secret []byte, err error) {
	if target == "" {
		return "", nil, fmt.Errorf("credential target name is empty")
	}
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	credRead := advapi32.NewProc("CredReadW")
	credFree := advapi32.NewProc("CredFree")

	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", nil, fmt.Errorf("encode credential target failed")
	}

	var credPtr unsafe.Pointer
	r1, _, callErr := credRead.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		return "", nil, fmt.Errorf("CredReadW failed for configured target: %v", callErr)
	}
	defer credFree.Call(uintptr(credPtr))

	c := (*credentialW)(credPtr)
	if c.UserName != nil {
		username = utf16PtrToString(c.UserName)
	}
	if c.CredentialBlob != nil && c.CredentialBlobSize > 0 && c.CredentialBlobSize <= 1<<20 {
		n := int(c.CredentialBlobSize)
		raw := make([]byte, n)
		copy(raw, unsafe.Slice(c.CredentialBlob, n))
		decoded := decodeBlob(raw)
		clear(raw)
		secret = []byte(decoded)
	}
	if len(secret) == 0 {
		return "", nil, fmt.Errorf("credential secret blob is empty for configured target")
	}
	return username, secret, nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var u []uint16
	for i := uintptr(0); i < 4096; i++ {
		ch := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if ch == 0 {
			break
		}
		u = append(u, ch)
	}
	return syscall.UTF16ToString(u)
}
