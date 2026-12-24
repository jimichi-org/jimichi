package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// the filter of the container is the strictest of the two while both stand,
// so it holds every call of the filter of the process, what the start and runc
// need on top, and nothing else
func TestContainerProfileHoldsTheList(t *testing.T) {
	for name, files := range map[string]Files{"relay.json": {}, "client.json": {Create: "dir"}} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "seccomp", name))
		if err != nil {
			t.Fatal(err)
		}
		var profile struct {
			Syscalls []struct{ Names []string }
		}
		if err := json.Unmarshal(raw, &profile); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, s := range profile.Syscalls {
			for _, name := range s.Names {
				got[name] = true
			}
		}
		want := []string{
			"execve", "arch_prctl", "bind", "listen", "epoll_create1", "eventfd2", "prlimit64", "getrlimit", "setrlimit", "mlockall",
			"landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self", "seccomp", "readlinkat",
			"fstatfs", "statx", "getdents64", "openat2",
		}
		for _, r := range allowed(0, files) {
			want = append(want, r.name)
		}
		for _, call := range want {
			if !got[call] {
				t.Errorf("%s lacks %s", name, call)
			}
		}
		for _, call := range want {
			delete(got, call)
		}
		for call := range got {
			t.Errorf("%s lets %s through, which neither the process nor its start needs", name, call)
		}
	}
}
