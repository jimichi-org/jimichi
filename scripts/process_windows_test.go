package scripts

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

// a job holds the processes a command starts, since Windows has no process
// group that a kill reaches; descendants started after adoption join the job
type tree struct{ job windows.Handle }

func own(*exec.Cmd) {}

func adopt(cmd *exec.Cmd) (*tree, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	return &tree{job}, nil
}

func (t *tree) stop() error { return windows.TerminateJobObject(t.job, 1) }

func (t *tree) release() { _ = windows.CloseHandle(t.job) }
