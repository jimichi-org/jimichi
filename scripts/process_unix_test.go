//go:build unix

package scripts

import (
	"errors"
	"os/exec"
	"syscall"
)

type tree struct{ group int }

func own(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func adopt(cmd *exec.Cmd) (*tree, error) { return &tree{cmd.Process.Pid}, nil }

func (t *tree) stop() error {
	if err := syscall.Kill(-t.group, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

func (t *tree) release() {}
