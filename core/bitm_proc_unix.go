//go:build !windows

package core

import (
	"os/exec"
	"syscall"
)

func bitmSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// bitmKillProcess kills the whole process group, so renderer and zygote
// children die with the browser instead of lingering and holding memory.
func bitmKillProcess(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}
