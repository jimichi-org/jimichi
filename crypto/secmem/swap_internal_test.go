package secmem

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const swapHead = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"

func TestSwapState(t *testing.T) {
	device := swapHead + "/dev/sdb                                partition\t4194304\t\t238512\t\t-2\n"
	for _, c := range []struct {
		name           string
		devices, limit string
		want           Swap
	}{
		{"no device", swapHead, "max\n", SwapNone},
		{"a device and a limit of zero", device, "0\n", SwapNone},
		{"a device and no limit", device, "max\n", SwapPossible},
		{"a device and a limit above zero", device, "1048576\n", SwapPossible},
		// cgroup v1 has no such file
		{"a device and no cgroup v2", device, "", SwapPossible},
		{"no device and no cgroup v2", swapHead, "", SwapNone},
		{"devices unreadable", "", "max\n", SwapUnknown},
		{"devices unreadable and a limit of zero", "", "0\n", SwapNone},
		{"nothing readable", "", "", SwapUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := [2]string{filepath.Join(dir, "swaps"), filepath.Join(dir, "memory.swap.max")}
			for i, text := range []string{c.devices, c.limit} {
				if text == "" {
					continue
				}
				if err := os.WriteFile(paths[i], []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := swapState(paths[0], paths[1]); got != c.want {
				t.Fatalf("swapState = %s, want %s", got, c.want)
			}
		})
	}
}

// swap is a line of the log under lockall and a warning without it
func TestSwapNotice(t *testing.T) {
	locked := Protected
	locked.LockAll = true
	for _, c := range []struct {
		p    Policy
		s    Swap
		want string
	}{
		{locked, SwapPossible, "swap is on, lockall "},
		{locked, SwapNone, ""},
		{locked, SwapUnknown, ""},
		{Protected, SwapPossible, "WARNING: swap is on"},
		{Baseline, SwapPossible, "WARNING: swap is on"},
		{Protected, SwapUnknown, "WARNING: whether swap is on could not be read"},
		{Protected, SwapNone, ""},
	} {
		got := swapNotice(c.p, c.s)
		if (c.want == "") != (got == "") || !strings.HasPrefix(got, c.want) {
			t.Errorf("swapNotice(%s, %s) = %q, want %q", c.p, c.s, got, c.want)
		}
	}
}

// where no page can be locked the notice does not depend on the policy
func TestPagingNotice(t *testing.T) {
	for goos, names := range map[string][]string{
		"windows": {"pagefile.sys", "hiberfil.sys", "WSL2"},
		"darwin":  {"on darwin", "paged out to disk"},
	} {
		got := pagingNotice(goos)
		for _, name := range append(names, "WARNING: ") {
			if !strings.Contains(got, name) {
				t.Errorf("pagingNotice(%s) = %q does not name %q", goos, got, name)
			}
		}
		if runtime.GOOS == goos && (SwapNotice(Baseline) != got || SwapNotice(Policy{Zero: true}) != got) {
			t.Errorf("SwapNotice on %s is not %q", goos, got)
		}
	}
}
