//go:build windows

package cred

import (
	"fmt"
	"syscall"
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

const credTypeGeneric = 1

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
