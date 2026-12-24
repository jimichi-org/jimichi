package cmdline

import (
	"flag"
	"io"
	"strings"
	"testing"
)

// parsing stops at the first word that is no flag, so what follows it would be
// silently left at its default. The word is named by its place, not its text
func TestStrayArgumentIsRefused(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"-consistency=true", "-period", "190ms"}, ""},
		{[]string{"-consistency", "true", "-period", "190ms"}, "argument 2 "},
		{[]string{"-period", "190ms", "secret.example:9000"}, "argument 3 "},
		{[]string{"-period", "190ms", "--", "x"}, "argument 4 "},
	} {
		fs := flag.NewFlagSet("node", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Bool("consistency", true, "")
		fs.Duration("period", 0, "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		err := Stray(fs, tc.args)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the refusal repeats the argument: %v", err)
		}
	}
}
