//go:build linux && amd64

package main

import (
	"io"
	"net"
	"net/http"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/internal/sandboxtest"
)

// open circuits use up file descriptors, so a word about a failed accept, on
// stdout or stderr, would tell that the node is full
func TestNodeShortOfDescriptorsPrintsNothing(t *testing.T) {
	admin := freeAddr(t)
	cmd := exec.Command(sandboxtest.Build(t, "0"), "-listen", "127.0.0.1:0", "-info", "127.0.0.1:0", "-stats", admin,
		"-auth=false", "-keymem", heldKeymem(false), "-sandbox", "auto")
	out := startNode(t, cmd)
	started := out.String()
	addrs := listening.FindStringSubmatch(started)
	cells, info := addrs[1], addrs[2]

	var was unix.Rlimit
	if err := unix.Prlimit(cmd.Process.Pid, unix.RLIMIT_NOFILE, nil, &was); err != nil {
		t.Fatal(err)
	}
	limit := func(soft uint64) {
		t.Helper()
		if err := unix.Prlimit(cmd.Process.Pid, unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: soft, Max: was.Max}, nil); err != nil {
			t.Fatal(err)
		}
	}
	web := &http.Client{Timeout: 500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	urls := []string{"http://" + info + "/descriptor", "http://" + admin + "/stats"}
	answered := func(url string) bool {
		resp, err := web.Get(url)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == http.StatusOK
	}

	limit(0)
	conn, err := net.Dial("tcp", cells)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, url := range urls {
		if answered(url) {
			t.Fatalf("%s answered with no descriptor left: the test measures nothing", url)
		}
	}
	limit(was.Cur)
	for _, url := range urls {
		waitUntil(t, "no answer from "+url+" with descriptors again", 10*time.Second, func() bool { return answered(url) }, out.String)
	}
	if got := out.String(); got != started {
		t.Errorf("the node was short of descriptors and printed %q", got[len(started):])
	}
	stopNode(t, cmd, out)
}
