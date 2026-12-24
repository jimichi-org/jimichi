package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// both modes of the client under -keymem all,lockall, which the manifests pass,
// refuse to start where the process cannot be locked: before the identity and
// before any request. linux refuses by the limit, 8 MiB here, another system
// has no such call
func TestClientRefusesLockall(t *testing.T) {
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	single := []string{"-nodes", strings.Join(bed.addrs, ","), "-info-port", bed.infoPort, "-auth=false", "-count", "1"}
	peer := append([]string{"-peer", "-mailbox", bed.addrs[2], "-mode", "fixed", "-admin", "127.0.0.1:0"}, single...)
	for name, args := range map[string][]string{"single": single, "peer": peer} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := append(args, "-harden=false", "-keymem", "all,lockall")
			cmd, want := exec.CommandContext(ctx, os.Args[0], args...), " lockall: requires linux; pass -keymem without it\n"
			if runtime.GOOS == "linux" {
				cmd = exec.CommandContext(ctx, "sh", append([]string{"-c", `ulimit -l 8192 && exec "$0" "$@"`, os.Args[0]}, args...)...)
				want = " lockall: RLIMIT_MEMLOCK is 8388608 bytes, need unlimited; raise it (docker --ulimit memlock=-1, LimitMEMLOCK=infinity) or pass -keymem all\n"
			}
			cmd.Env = append(os.Environ(), asClient+"=1")
			out, _ := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || strings.Count(string(out), "\n") != 1 || !strings.HasSuffix(string(out), want) {
				t.Fatalf("%v, want code 1 and the one line%s:\n%s", cmd.ProcessState, want, out)
			}
			if n := bed.info.requests.Load(); n != 0 {
				t.Fatalf("%d requests before the refusal", n)
			}
		})
	}
}
