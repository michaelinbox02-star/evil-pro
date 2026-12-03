//go:build windows

package core

import (
	"os/exec"
	"syscall"
)

func bitmSysProcAttr() *syscall.SysProcAttr {
	return nil
}

func bitmKillProcess(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
