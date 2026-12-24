package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

// one value and nothing after it, no field the type does not have
func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("data after the value")
	}
	return nil
}

// io.EOF only where the input ends between two members. gzip takes a
// ByteReader byte by byte, so r stands right after the member
func readMember(zr *gzip.Reader, r flate.Reader) ([]byte, error) {
	if err := zr.Reset(r); err != nil {
		return nil, err
	}
	zr.Multistream(false)
	return io.ReadAll(zr)
}

// the first bytes of every member the writer makes
func memberHeader() []byte {
	var b bytes.Buffer
	_ = gzip.NewWriter(&b).Close()
	return b.Bytes()[:10]
}

// a run in a file of traces, without its frames
type traceRef struct {
	path    string
	offset  int64
	sum     string // SHA-256 of its line
	head    traceHead
	started time.Time
	// null without an index, which a recording that was cut short leaves none of
	load *loadMark
}

type traceFile struct {
	refs   []traceRef
	sha256 string
	// bytes after the last whole run
	tail int64
}

// an unfinished member is read over only at the end of the file, where a
// recording that was cut short leaves one: a member after it means the file
// was damaged in the middle
func scanTraces(path string) (traceFile, error) {
	var out traceFile
	fail := func(format string, a ...any) (traceFile, error) {
		return traceFile{}, fmt.Errorf(filepath.Base(path)+": "+format, a...)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	if out.sha256, err = sha256Of(b); err != nil {
		return out, err
	}
	r := bytes.NewReader(b)
	var zr gzip.Reader
	for {
		start := len(b) - r.Len()
		line, err := readMember(&zr, r)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			if bytes.Contains(b[start+1:], memberHeader()) {
				return fail("run %d is damaged and others follow it: %w", len(out.refs), err)
			}
			out.tail = int64(len(b) - start)
			return out, nil
		}
		row, started, err := parseTraceRow(line)
		if err != nil {
			return fail("run %d: %w", len(out.refs), err)
		}
		if row.OrderIndex != len(out.refs) {
			return fail("run %d carries the order index %d", len(out.refs), row.OrderIndex)
		}
		sum, err := sha256Of(line)
		if err != nil {
			return out, err
		}
		out.refs = append(out.refs, traceRef{path: path, offset: int64(start), sum: sum, head: row.traceHead, started: started})
	}
}

func (r traceRef) read() (traceRow, error) {
	f, err := os.Open(r.path)
	if err != nil {
		return traceRow{}, err
	}
	defer f.Close()
	if _, err := f.Seek(r.offset, io.SeekStart); err != nil {
		return traceRow{}, err
	}
	line, err := readMember(new(gzip.Reader), bufio.NewReader(f))
	if err != nil {
		return traceRow{}, err
	}
	row, _, err := parseTraceRow(line)
	if err == nil && !reflect.DeepEqual(row.traceHead, r.head) {
		err = errors.New("the file changed while it was read")
	}
	return row, err
}

func parseTraceRow(line []byte) (traceRow, time.Time, error) {
	var row traceRow
	if err := decodeStrict(line, &row); err != nil {
		return row, time.Time{}, err
	}
	started, err := row.check()
	return row, started, err
}

func (r traceRow) check() (time.Time, error) {
	var none time.Time
	started, err := time.Parse(time.RFC3339Nano, r.StartedAt)
	if err != nil {
		return none, err
	}
	ended, err := time.Parse(time.RFC3339Nano, r.EndedAt)
	if err != nil {
		return none, err
	}
	known := []string{reasonBroken, reasonLimited, reasonMismatch, reasonSetupFailed}
	unset := slices.Contains(r.Reasons, reasonSetupFailed)
	switch {
	case r.Schema != traceSchema:
		return none, fmt.Errorf("schema %q, want %s", r.Schema, traceSchema)
	case ended.Before(started):
		return none, fmt.Errorf("ended at %s, before its start %s", r.EndedAt, r.StartedAt)
	case r.Flows < 1 || r.Hops < 1 || r.Duration < 1 || r.Repeat < 0:
		return none, fmt.Errorf("%d flows over %d hops for %d us, repeat %d", r.Flows, r.Hops, r.Duration, r.Repeat)
	case r.Seed != lab.Derive(r.BaseSeed, uint64(r.Repeat)):
		return none, fmt.Errorf("seed %d is not that of repeat %d of %d", r.Seed, r.Repeat, r.BaseSeed)
	case r.Clean != (len(r.Reasons) == 0) || slices.ContainsFunc(r.Reasons, func(s string) bool { return !slices.Contains(known, s) }):
		return none, fmt.Errorf("clean %v with the reasons %q", r.Clean, r.Reasons)
	}
	flows := r.Flows
	if unset {
		flows = 0
	}
	for _, t := range []struct {
		name   string
		traces [][]int64
	}{{"entry", r.Entry}, {"exit", r.Exit}, {"entry_back", r.EntryBack}, {"exit_back", r.ExitBack}} {
		if len(t.traces) != flows {
			return none, fmt.Errorf("%s holds %d traces, want %d", t.name, len(t.traces), flows)
		}
		for i, frames := range t.traces {
			if !slices.IsSorted(frames) {
				return none, fmt.Errorf("%s of flow %d goes back in time", t.name, i)
			}
		}
	}
	return started, nil
}

// the index beside a file of traces, when the recording lived to write it: it
// names the bytes of the file, and gives every run its load mark
func (t *traceFile) join(path string) error {
	name := filepath.Base(path)
	id, ok := strings.CutPrefix(name, "traces-")
	id, gz := strings.CutSuffix(id, ".jsonl.gz")
	if !ok || !gz {
		return fmt.Errorf("%s: want traces-<stamp>.jsonl.gz", name)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(path), "trace-"+id+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var idx traceIndex
	if err := decodeStrict(b, &idx); err != nil {
		return fmt.Errorf("trace-%s.json: %w", id, err)
	}
	switch {
	case idx.Schema != traceIndexSchema || idx.Traces != name:
		return fmt.Errorf("trace-%s.json: schema %q of %q", id, idx.Schema, idx.Traces)
	case idx.SHA256 != t.sha256:
		return fmt.Errorf("%s: SHA-256 %s, its index has %s", name, t.sha256, idx.SHA256)
	case len(idx.Runs) != len(t.refs):
		return fmt.Errorf("%s: %d runs, its index has %d", name, len(t.refs), len(idx.Runs))
	}
	for i := range t.refs {
		if !reflect.DeepEqual(idx.Runs[i].traceHead, t.refs[i].head) || idx.Runs[i].StartedAt != stamp(t.refs[i].started) {
			return fmt.Errorf("%s: run %d is not the one its index has", name, i)
		}
		t.refs[i].load = &idx.Runs[i].loadMark
	}
	return nil
}
