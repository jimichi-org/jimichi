//go:build unix

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

const mainArgsEnv = "JIMICHI_TEST_MAIN_ARGS"

func TestMain(m *testing.M) {
	if args, ok := os.LookupEnv(mainArgsEnv); ok {
		os.Args = append(os.Args[:1], strings.Split(args, "\n")...)
		main()
	}
	os.Exit(m.Run())
}

// the reader of stdout is gone: the command lives through the write, reports
// it and cleans up, where the default action of SIGPIPE would end it at once
func TestAClosedStdoutIsAReportedError(t *testing.T) {
	s := jcrypto.SuiteC25519
	path := vaultAt(t)
	commands := map[string][]string{"keygen-ca": {"keygen-ca"}}
	if !testing.Short() {
		commands["vault init"] = append([]string{"vault"}, initArgs(s, path, nil, newContact(t, s, addrOf("relay-5")))...)
	}
	for name, args := range commands {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), mainArgsEnv+"="+strings.Join(args, "\n"))
		var stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = w, &stderr
		err = cmd.Run()
		w.Close()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(stderr.String(), "broken pipe") {
			t.Fatalf("%s into a closed pipe: %v, stderr %q", name, err, stderr.String())
		}
	}
	noVault(t, path)
}
