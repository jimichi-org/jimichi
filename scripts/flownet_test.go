package scripts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const flownetDocker = `#!/usr/bin/env bash
printf '%s\n' "$1" >>"$CALLS"
[ "$1" != build ] || { echo sha256:built; exit; }
printf '%s\n' "$@" >"$CALLS.run"
`

// an ordinary user on any system the tests run on
const flownetID = `#!/usr/bin/env bash
echo "${ID:-1000}"
`

type flownetStand struct {
	t          *testing.T
	work, bin  string
	calls, env string
}

func newFlownetStand(t *testing.T) flownetStand {
	t.Helper()
	s := flownetStand{t: t, work: filepath.Join(t.TempDir(), "work"), bin: t.TempDir()}
	s.calls = filepath.Join(s.bin, "calls")
	for name, text := range map[string]string{"docker": flownetDocker, "id": flownetID} {
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"shared/plan.json", "shared/fit.jsonl.gz", "shared/choose.jsonl.gz", "shared/weights/none-real-late-1.npz", "private/truth.json"} {
		s.put(name)
	}
	return s
}

func (s flownetStand) put(name string) {
	s.t.Helper()
	path := filepath.Join(s.work, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, 0o644)); err != nil {
		s.t.Fatal(err)
	}
}

// the exit code, what was said, the docker commands and the arguments of the
// last docker run
func (s flownetStand) run(args ...string) (int, string, string, []string) {
	s.t.Helper()
	cmd := fixture(s.t, bash(s.t), append([]string{filepath.ToSlash(filepath.Join(filepath.Dir(script(s.t, "x")), "..", "flownet", "run.sh"))}, args...)...)
	cmd.Dir = s.t.TempDir()
	cmd.Env = append(os.Environ(), "PATH="+s.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+filepath.ToSlash(s.calls), "JOBS=2", s.env)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.t.Fatal(err)
	}
	calls, _ := os.ReadFile(s.calls)
	given, _ := os.ReadFile(s.calls + ".run")
	return cmd.ProcessState.ExitCode(), string(out), string(calls), strings.Split(strings.TrimSpace(string(given)), "\n")
}

// the container has no network, writes to shared alone and is of the image
// built from the files as they are; the truth beside shared does not stop it
func TestFlownetContainerSeesSharedAlone(t *testing.T) {
	s := newFlownetStand(t)
	for step, want := range map[string]string{
		"train": "train.py train /shared --jobs 2", "freeze": "train.py freeze /shared", "score": "score.py /shared", "test": "test_known.py",
	} {
		args := []string{step}
		if step != "test" {
			args = append(args, s.work)
		}
		status, out, _, given := s.run(args...)
		if status != 0 {
			t.Fatalf("%s: status %d, %s", step, status, out)
		}
		line := strings.Join(given, " ")
		for _, flag := range []string{"--rm", "--pull never", "--network none", "--read-only", "--tmpfs /tmp", "--cap-drop ALL", "--security-opt no-new-privileges"} {
			if !strings.Contains(line, " "+flag+" ") {
				t.Errorf("%s: no %s in %s", step, flag, line)
			}
		}
		if !strings.HasSuffix(line, " sha256:built "+want) {
			t.Errorf("%s: %s, want the image just built and %s", step, line, want)
		}
		if clock := strings.Contains(line, "--env HOST_CLOCK="); clock != (step == "freeze") {
			t.Errorf("%s: the clock of the host given: %v", step, clock)
		}
		var mounts []string
		for _, arg := range given {
			if strings.HasPrefix(arg, "type=") {
				mounts = append(mounts, arg)
			}
			if arg == "-v" || strings.HasPrefix(arg, "--volume") || arg == "--privileged" || strings.HasPrefix(arg, "--cap-add") {
				t.Errorf("%s: %s", step, arg)
			}
		}
		if step == "test" {
			if len(mounts) != 0 {
				t.Errorf("test: mounts %v", mounts)
			}
			continue
		}
		if len(mounts) != 1 || !strings.HasPrefix(mounts[0], "type=bind,source=") || !strings.HasSuffix(mounts[0], "/work/shared,target=/shared") {
			t.Errorf("%s: mounts %v, want shared alone", step, mounts)
		}
	}
}

func TestFlownetRefusesBeforeAnythingRuns(t *testing.T) {
	for name, c := range map[string]struct {
		args   []string
		change func(flownetStand) error
		env    string
		want   string
	}{
		"no step":          {args: []string{}, want: "usage"},
		"another step":     {args: []string{"build", "WORK"}, want: "usage"},
		"no directory":     {args: []string{"train"}, want: "usage"},
		"one too many":     {args: []string{"train", "WORK", "WORK"}, want: "usage"},
		"shared itself":    {args: []string{"train", "WORK/shared"}, want: "shared/shared is not a directory"},
		"private":          {args: []string{"train", "WORK/private"}, want: "private/shared is not a directory"},
		"the truth":        {change: func(s flownetStand) error { s.put("shared/truth.json"); return nil }, want: "shared/truth.json has no place"},
		"traces":           {change: func(s flownetStand) error { s.put("shared/traces-1.jsonl.gz"); return nil }, want: "traces-1.jsonl.gz has no place"},
		"a killed export":  {change: func(s flownetStand) error { s.put("shared/.tmp-1"); return nil }, want: ".tmp-1 has no place"},
		"truth in weights": {change: func(s flownetStand) error { s.put("shared/weights/truth.json"); return nil }, want: "weights/truth.json has no place"},
		"a directory":      {change: func(s flownetStand) error { return os.Mkdir(filepath.Join(s.work, "shared", "plan"), 0o755) }, want: "shared/plan has no place"},
		"a link": {change: func(s flownetStand) error {
			return os.Symlink(filepath.Join(s.work, "private", "truth.json"), filepath.Join(s.work, "shared", "test.jsonl.gz"))
		}, want: "test.jsonl.gz has no place"},
		"shared a link": {change: func(s flownetStand) error {
			shared := filepath.Join(s.work, "shared")
			return errors.Join(os.Rename(shared, shared+"-was"), os.Symlink(filepath.Join(s.work, "private"), shared))
		}, want: "shared is a symbolic link"},
		"root": {env: "ID=0", want: "ordinary user"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFlownetStand(t)
			s.env = c.env
			if name == "root" && !onLinux(t) {
				t.Skip("the container keeps its own user here")
			}
			if c.change != nil {
				if err := c.change(s); err != nil {
					t.Skip(err)
				}
			}
			args := []string{"score", s.work}
			if c.args != nil {
				args = slices.Clone(c.args)
				for i := range args {
					args[i] = strings.Replace(args[i], "WORK", filepath.ToSlash(s.work), 1)
				}
			}
			status, out, calls, _ := s.run(args...)
			if status != 2 || !strings.Contains(out, c.want) || calls != "" {
				t.Errorf("status %d, said %q, docker %q; want 2 and %q", status, out, calls, c.want)
			}
		})
	}
}

func onLinux(t *testing.T) bool {
	t.Helper()
	out, err := fixture(t, bash(t), "-c", "uname -s").Output()
	return err == nil && strings.TrimSpace(string(out)) == "Linux"
}

// what goes into the image is named by hash, and its workflow runs on the
// changes of either end of the exchange: the network and the exporter
func TestFlownetIsPinned(t *testing.T) {
	read := func(name ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{".."}, name...)...))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	docker := read("flownet", "Dockerfile")
	if froms := regexp.MustCompile(`(?im)^FROM .*$`).FindAllString(docker, -1); len(froms) != 1 || !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(froms[0]) {
		t.Errorf("Dockerfile: %q, want one image by digest", froms)
	}
	for _, want := range []string{"--require-hashes", "--no-deps"} {
		if strings.Count(docker, want) != strings.Count(docker, "pip install") {
			t.Errorf("Dockerfile: pip install without %s", want)
		}
	}
	for _, line := range regexp.MustCompile(`(?m)^COPY .*$`).FindAllString(docker, -1) {
		if !strings.HasPrefix(line, "COPY --chmod=0644 ") {
			t.Errorf("Dockerfile: %q keeps the modes of the checkout, which the user of the container may not read", line)
		}
	}
	wheels := strings.ReplaceAll(read("flownet", "requirements.txt"), "\\\n", "")
	pinned := regexp.MustCompile(`^[a-z0-9-]+==[0-9][0-9a-z.+]* +--hash=sha256:[0-9a-f]{64}$`)
	n := 0
	for _, line := range strings.Split(wheels, "\n") {
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "--") {
			continue
		}
		n++
		if !pinned.MatchString(line) {
			t.Errorf("requirements.txt: %q is not one version by one hash", line)
		}
	}
	if n < 2 {
		t.Errorf("requirements.txt names %d packages", n)
	}
	workflow := read(".github", "workflows", "flownet.yml")
	paths := "    paths:\n      - flownet/**\n      - cmd/lab/flow*.go\n      - cmd/lab/trace.go\n      - .github/workflows/flownet.yml\n"
	if strings.Count(workflow, paths) != 2 || strings.Count(workflow, "paths:") != 2 {
		t.Error("flownet.yml does not run on the changes of flownet/ and of its exporter")
	}
}
