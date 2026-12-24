//go:build windows

package main

import (
	"errors"
	"syscall"
	"unsafe"
)

// openInBrowser opens rawURL in the default browser via ShellExecuteW.
// Using ShellExecuteW directly avoids spawning cmd.exe or powershell.exe, so
// no console window flashes when running under -H windowsgui builds.
func openInBrowser(rawURL string) error {
	shell32 := syscall.NewLazyDLL("shell32.dll")
	proc := shell32.NewProc("ShellExecuteW")

	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return errors.New("invalid verb")
	}
	target, err := syscall.UTF16PtrFromString(rawURL)
	if err != nil {
		return errors.New("invalid url")
	}
	// hwnd=0, lpOperation="open", lpFile=url, lpParameters=nil, lpDirectory=nil, nShowCmd=SW_SHOWNORMAL(1)
	r, _, _ := proc.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		1,
	)
	// ShellExecuteW returns an HINSTANCE value > 32 on success.
	if r <= 32 {
		return errors.New("ShellExecuteW failed to open default browser")
	}
	return nil
}
