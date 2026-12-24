package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// the filter of the container is the strictest of the two while both stand,
// so it holds every call of the filter of the node, what the start and runc
// need on top, and nothing else
func TestContainerProfileHoldsTheList(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "seccomp", "relay.json"))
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
	for _, r := range allowed(0) {
		want = append(want, r.name)
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("the profile lacks %s", name)
		}
		delete(got, name)
	}
	for name := range got {
		t.Errorf("the profile lets %s through, which neither the node nor its start needs", name)
	}
}
