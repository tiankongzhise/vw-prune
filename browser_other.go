//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"runtime"
)

// openInBrowser is only called when the user explicitly passes --open-browser.
func openInBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	if err := cmd.Start(); err != nil {
		return errors.New("failed to launch system browser opener")
	}
	return cmd.Process.Release()
}
