//go:build unix

package code

import (
	"os/exec"
	"syscall"
)

// ownGroup makes cmd the leader of its own process group and has a cancelled
// context kill the whole group, so that the processes Semgrep and git start
// do not outlive them.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
