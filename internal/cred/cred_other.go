//go:build !windows

package cred

import "fmt"

// ReadGeneric is only supported on Windows. Non-Windows builds return an error.
func ReadGeneric(target string) (username string, secret []byte, err error) {
	return "", nil, fmt.Errorf("Windows Credential Manager is only available on Windows; load credentials on a Windows host")
}

// WriteGeneric is only supported on Windows. Non-Windows builds return an error.
func WriteGeneric(target, username string, secret []byte) error {
	return fmt.Errorf("Windows Credential Manager is only available on Windows; use SQLite encrypted storage on this host")
}
