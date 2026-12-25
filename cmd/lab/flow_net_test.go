package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// from a live chain of 4 flows to the verdict with the network itself in
// between: every step of it goes through run.sh, and the truth of the test
// lies in private/ when the container scores. The numbers of four flows over
// two seconds say nothing, so none is looked at
func TestFlowPathThroughTheContainer(t *testing.T) {
	if os.Getenv("JIMICHI_FLOWNET") == "" {
		t.Skip("JIMICHI_FLOWNET is not set: builds the image of flownet/ and trains 66 models in it")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "flownet", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const work = "artifacts/flow/work"
	shared, private := filepath.Join(work, "shared"), filepath.Join(work, "private")
	flownet := func(step string, want int, says string) {
		t.Helper()
		began := time.Now()
		cmd := exec.Command("bash", filepath.ToSlash(script), step, work)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		t.Logf("%s in %s", step, time.Since(began).Round(time.Second))
		if status := cmd.ProcessState.ExitCode(); status != want || !strings.Contains(string(out), says) {
			t.Fatalf("%s: status %d, want %d and %q:\n%s", step, status, want, says, out)
		}
	}
	record := func(seed int) string { return recordTraces(t, seed, 2, fourLevels, "-duration", "2s") }

	plan := planOf(testFlows, 2*time.Second, 2, 2, 2, 2)
	flowStand(t, plan)
	mustPhase(t, "fit", work, record(671), record(672))
	flownet("train", 0, "66 to train")
	flownet("freeze", 0, "66 models frozen")
	tests := record(673)
	mustPhase(t, "test", work, tests)
	truth := getFile(t, filepath.Join(private, "truth.json"))

	putFile(t, filepath.Join(shared, "truth.json"), string(truth))
	flownet("score", 2, "truth.json has no place in the directory of the attacker")
	if err := os.Remove(filepath.Join(shared, "truth.json")); err != nil {
		t.Fatal(err)
	}
	flownet("score", 0, "")
	scores := getFile(t, filepath.Join(shared, "scores.jsonl.gz"))
	flownet("score", 1, "scores.jsonl.gz has no place")
	if !bytes.Equal(scores, getFile(t, filepath.Join(shared, "scores.jsonl.gz"))) || !bytes.Equal(truth, getFile(t, filepath.Join(private, "truth.json"))) {
		t.Error("a step changed what an earlier one wrote")
	}

	status, _, stderr, dir := judgeFlows(t, work)
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	r := readFlowReport(t, only(t, filepath.Join(dir, "flow-*.json")))
	rows := 0
	for _, row := range r.Rows {
		if row.Attack == attackNetwork {
			rows++
			if row.AUC == nil {
				t.Errorf("%s: no AUC of the network", row.Run)
			}
		}
	}
	if blind := readLines[flowBlindRow](t, filepath.Join(shared, "test.jsonl.gz")); rows != len(blind) || rows == 0 {
		t.Errorf("the network scored %d runs of %d", rows, len(blind))
	}
	if len(r.Models) != plan.variantCount() || slices.ContainsFunc(r.All.Verdicts, func(v flowVerdict) bool { return v.Outcome != outcomeFewRuns }) {
		t.Errorf("%d models, verdicts %v", len(r.Models), outcomesOf(r.All.Verdicts))
	}
}
