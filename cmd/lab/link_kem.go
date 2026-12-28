package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

// the sets that run links; the others measure none or have a registered plan
var kemSets = []string{"main", "rates", "paced", "cover", conversationTopology, "silent", "perf"}

// a stand-in for tests
var checkKEM = link.CheckKEM

// the KEMs of an invocation, the control first: one for every set but perf,
// which measures ML-KEM-1024 only against the classical link of the same
// repeat, whose cells run in random order. "suite" is refused, since a row
// names a link and not the rule that picked it
func linkKEMs(set, list string) ([]link.KEM, error) {
	var out []link.KEM
	for _, f := range strings.Split(list, ",") {
		k, err := link.ParseKEM(strings.TrimSpace(f))
		if err != nil || k == link.KEMDefault || slices.Contains(out, k) {
			return nil, fmt.Errorf("-link-kem %q: none or mlkem1024, each at most once", list)
		}
		out = append(out, k)
	}
	switch {
	case set == "perf" && out[0] != link.KEMNone:
		return nil, fmt.Errorf("-link-kem %q: the perf set takes none or none,mlkem1024, the control first", list)
	case set != "perf" && len(out) > 1:
		return nil, fmt.Errorf("-link-kem %q: the %s set runs over one link", list, set)
	}
	return out, nil
}

// whether the suite has the KEM, code 2, and whether the library works, code 1,
// both before the first run
func probeKEM(s jcrypto.Suite, kems []link.KEM) (int, error) {
	p, err := suite.New(s)
	if err != nil {
		return 1, err
	}
	for _, k := range kems {
		if _, err := k.Resolve(p); err != nil {
			return 2, fmt.Errorf("-link-kem %v on %v: %w", k, s, err)
		}
		if err := checkKEM(p, k); err != nil {
			return 1, fmt.Errorf("-link-kem %v: %w", k, err)
		}
	}
	return 0, nil
}

func kemList(kems []link.KEM) string {
	names := make([]string, len(kems))
	for i, k := range kems {
		names[i] = k.String()
	}
	return strings.Join(names, ",")
}

// what a printed line or the name of a test adds over another link than the
// classical one, which the reports name and the print leaves out
func kemTag(kem string) string {
	if kemOf(kem) == link.KEMNone.String() {
		return ""
	}
	return " kem=" + kem
}

// the same for the end-to-end handshake
func e2eKEMTag(kem string) string {
	if kemOf(kem) == link.KEMNone.String() {
		return ""
	}
	return " e2e_kem=" + kem
}

// a report from before the field had no renewals of the keys
func renewOf(every string) string {
	if every == "" {
		return time.Duration(0).String()
	}
	return every
}

func e2eRenewTag(every string) string {
	if renewOf(every) == renewOf("") {
		return ""
	}
	return " e2e_renew=" + every
}
