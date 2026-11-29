//go:build unix

package scripts

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
)

type tree struct{ group int }

var live sync.Map

func own(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func adopt(cmd *exec.Cmd) (*tree, error) {
	t := &tree{cmd.Process.Pid}
	live.Store(t, struct{}{})
	return t, nil
}

func (t *tree) stop() error {
	if err := syscall.Kill(-t.group, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

func (t *tree) release() { live.Delete(t) }

// fixtures sit in their own process groups, out of reach of a terminal
// Ctrl-C, so the test binary passes the interrupt on before it dies of it
func stopOnInterrupt() {
	if signal.Ignored(os.Interrupt) {
		return
	}
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-interrupts
		live.Range(func(t, _ any) bool {
			_ = t.(*tree).stop()
			return true
		})
		signal.Stop(interrupts)
		_ = syscall.Kill(os.Getpid(), sig.(syscall.Signal))
	}()
}
