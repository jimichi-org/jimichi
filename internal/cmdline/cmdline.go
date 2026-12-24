// Package cmdline holds what cmd/relay and cmd/client both check on their
// command lines.
package cmdline

import (
	"flag"
	"fmt"
)

// Stray refuses a word that is no flag, where the parsing of args stopped. It
// is named by its place alone: an argument may be an address
func Stray(fs *flag.FlagSet, args []string) error {
	if fs.NArg() == 0 {
		return nil
	}
	return fmt.Errorf("argument %d is not a flag, and what follows it was not read; a switch takes its value as -name=false", len(args)-fs.NArg()+1)
}
