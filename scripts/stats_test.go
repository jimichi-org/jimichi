package scripts

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// two relays behind forwards that come up, except to the one FAILS names,
// whose port somebody else holds
const statsKubectl = `#!/usr/bin/env bash
args="$*"
n=$(printf '%s\n' "$args" | sed -n 's/.*\(relay-\|hop=\)\([0-9]\).*/\2/p')
case "$args" in
  *"get deployment -l app=relay"*) printf 'relay-1\nrelay-2\n' ;;
  *"get deployment relay-"*) printf 'app=relay,hop=%s,' "$n" ;;
  *" get rs "*) printf '1 hash%s\n' "$n" ;;
  *" get pods "*) printf 'relay-%s-pod\n' "$n" ;;
  *" port-forward "*)
    echo "$args" >>"$KUBECTL_CALLS"
    port=$(printf '%s\n' "$args" | sed -n 's/.* \([0-9]*\):9101$/\1/p')
    if [ "${FAILS:-}" = "$n" ]; then
      echo "unable to listen on port $port: address already in use" >&2
      exit 1
    fi
    echo "Forwarding from 127.0.0.1:$port -> 9101"
    trap 'exit 0' TERM
    while :; do sleep 0.1; done ;;
esac
`

// whatever listens on the port answers, as it would to the real curl; HTTP
// names a status the listener gives instead of the counters
const statsCurl = `#!/usr/bin/env bash
echo "curl $*" >>"$KUBECTL_CALLS"
if [ -n "${HTTP:-}" ]; then
  case " $* " in *" -f"*) echo "curl: (22) The requested URL returned error: $HTTP" >&2; exit 22 ;; esac
fi
url="${!#}"
port=${url%/stats}
printf '{"port":%s}\n' "${port##*:}"
`

func stats(t *testing.T, env ...string) (status int, stdout, stderr, calls string) {
	t.Helper()
	shell, bin := bash(t), t.TempDir()
	for name, text := range map[string]string{"kubectl": statsKubectl, "curl": statsCurl} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(bin, "calls")
	cmd := fixture(t, shell, script(t, "stats.sh"))
	cmd.Dir = t.TempDir()
	cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "KUBECTL_CALLS="+filepath.ToSlash(log)), env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	recorded, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String(), string(recorded)
}

// the counters printed for a relay came through its own forward: one that did
// not come up, or an answer that is no success, ends the pass with a status
// and prints no line for that relay
func TestStatsPrintsOnlyWhatItsForwardsBring(t *testing.T) {
	t.Parallel()
	status, stdout, stderr, calls := stats(t)
	if status != 0 || stdout != "relay-1 {\"port\":19101}\nrelay-2 {\"port\":19102}\n" || stderr != "" {
		t.Fatalf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	for _, want := range []string{
		"port-forward --address 127.0.0.1 pod/relay-1-pod 19101:9101",
		"port-forward --address 127.0.0.1 pod/relay-2-pod 19102:9101",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}
	status, stdout, stderr, _ = stats(t, "FAILS=2")
	if status != 1 || stdout != "relay-1 {\"port\":19101}\n" || !strings.Contains(stderr, "port-forward relay-2 exited") || !strings.Contains(stderr, "address already in use") {
		t.Errorf("a forward that failed: status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	status, stdout, stderr, _ = stats(t, "HTTP=500")
	if status != 1 || stdout != "" || !strings.Contains(stderr, "relay-1: no counters from its admin port") {
		t.Errorf("an error answer: status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

// every request of the scripts goes to a loopback port, and neither a proxy
// of the environment nor a .curlrc has a say in it
func TestScriptsAskLoopbackDirectly(t *testing.T) {
	call := regexp.MustCompile(`(?:^|[|(;{]|\bif|!)\s*(curl\b[^\n]*)`)
	files, err := filepath.Glob("*.sh")
	if err != nil || len(files) == 0 {
		t.Fatalf("no scripts: %v", err)
	}
	calls := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range call.FindAllStringSubmatch(line, -1) {
				calls++
				if !strings.HasPrefix(m[1], "curl -q --noproxy '*' ") {
					t.Errorf("%s: %s", file, strings.TrimSpace(line))
				}
			}
			if strings.Contains(line, "localhost:") {
				t.Errorf("%s: a port of localhost by name: %s", file, strings.TrimSpace(line))
			}
		}
	}
	if calls == 0 {
		t.Fatal("no curl call found in the scripts")
	}
}

func TestLoopbackRequestsTakeNoProxy(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	serve := func(name string, seen *[]string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			*seen = append(*seen, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, body))
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	for _, c := range []struct{ file, source string }{
		{"introduce.sh", `eval "$(sed -n '/^put_card() {/,/^}/p' "$1/introduce.sh")"`},
		{"checks.sh", `. "$1/checks.sh"`},
	} {
		var direct, proxied []string
		admin, proxy := serve("admin", &direct), serve("proxy", &proxied)
		at, err := url.Parse(admin.URL)
		if err != nil {
			t.Fatal(err)
		}
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, ".curlrc"), []byte("proxy = \""+proxy.URL+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := fixture(t, bash(t), "-c", `. "$1/lib.sh"; `+c.source+`; put_card "$2" c25519:card`, "bash",
			filepath.ToSlash(filepath.Dir(script(t, c.file))), at.Port())
		cmd.Env = append(os.Environ(), "http_proxy="+proxy.URL, "no_proxy=", "NO_PROXY=", "HOME="+filepath.ToSlash(home), "CURL_HOME="+home)
		out, err := cmd.CombinedOutput()
		admin.Close()
		proxy.Close()
		if err != nil || strings.TrimSpace(string(out)) != strconv.Itoa(http.StatusNoContent) || len(proxied) != 0 || len(direct) != 1 || direct[0] != "PUT /contact c25519:card" {
			t.Errorf("%s: %v, output %q, the port saw %q, the proxy %q", c.file, err, out, direct, proxied)
		}
	}
}
