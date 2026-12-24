//go:build linux && amd64

package keymem

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"testing"
)

func fuzzJSON(f *testing.F, v any) []byte {
	f.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		f.Fatal(err)
	}
	return b
}

func FuzzIPCFrame(f *testing.F) {
	f.Add(ipcRawFrame(captureBody(ipcNonce)), uint16(76))
	f.Add(ipcRawFrame([]byte("{}")), uint16(1))
	f.Add([]byte{0, 0, 0, 0}, uint16(9))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 1}, uint16(9))
	f.Fuzz(func(t *testing.T, raw []byte, limit uint16) {
		r := bytes.NewReader(raw)
		body, err := readFrame(r, int(limit))
		if len(raw) >= 4 {
			n := binary.BigEndian.Uint32(raw)
			if want := n > 0 && n <= uint32(limit) && uint64(len(raw)) >= uint64(n)+4; want != (err == nil) {
				t.Fatalf("a frame of %d in %d bytes: %v", n, len(raw), err)
			}
		} else if err == nil {
			t.Fatal("a cut header is accepted")
		}
		if err != nil {
			if body != nil {
				t.Fatal("a refused frame gives a body")
			}
			return
		}
		if again := ipcRawFrame(body); !bytes.Equal(again, raw[:len(raw)-r.Len()]) {
			t.Fatalf("%x encodes again as %x", raw, again)
		}
	})
}

// the tokens of a document in one order, so that only a member that is missing,
// repeated or spelled otherwise tells two documents of one value apart
func jsonTokens(t *testing.T, raw []byte) []string {
	t.Helper()
	var out []string
	for d := json.NewDecoder(bytes.NewReader(raw)); ; {
		tok, err := d.Token()
		if err == io.EOF {
			slices.Sort(out)
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%T %v", tok, tok))
	}
}

// a config that passes says the same when it is written and read again, and
// names every member once, those of its relays too
func FuzzIPCConfig(f *testing.F) {
	good := fuzzJSON(f, ipcTestConfig())
	f.Add(good)
	f.Add(bytes.Replace(good, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1))
	f.Add(bytes.Replace(good, []byte(`"version"`), []byte(`"Version"`), 1))
	f.Add(bytes.Replace(good, []byte(`"bundle":"AQ=="`), []byte(`"bundle":"AQ==","bundle":"AQ=="`), 1))
	f.Add(append(bytes.Clone(good), '1'))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var c childConfig
		if decodeStrict(raw, &c) != nil || c.validate() != nil {
			return
		}
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var again childConfig
		if err := decodeStrict(b, &again); err != nil || !reflect.DeepEqual(again, c) {
			t.Fatalf("%s reads again as %+v: %v", raw, again, err)
		}
		if !slices.Equal(jsonTokens(t, raw), jsonTokens(t, b)) {
			t.Fatalf("%s is accepted with other members than %s", raw, b)
		}
	})
}

func FuzzIPCStatuses(f *testing.F) {
	kinds := []string{"configured", "workload-ready", "capture-returned", "cleaned", "failed"}
	c := ipcTestConfig()
	data := statusTestData(c)
	frame := func(seq uint64, kind string, d any) []byte {
		return ipcRawFrame(fuzzJSON(f, statusEnvelope{Version: 1, Nonce: &c.Nonce, Seq: seq, Type: kind, Data: fuzzJSON(f, d)}))
	}
	stream := func(count int) []byte {
		var raw []byte
		for i, d := range data[:count] {
			raw = append(raw, frame(uint64(i+1), kinds[i], d)...)
		}
		return raw
	}
	for n := range 5 {
		f.Add(stream(n))
	}
	failed := failedData{LastOK: "workload-ready", ErrorClass: "lifecycle_failed"}
	f.Add(append(stream(2), frame(3, "failed", failed)...))
	f.Add(slices.Concat(stream(2), frame(3, "failed", failed), frame(4, "failed", failed)))
	f.Add(frame(2, "configured", data[0]))
	nowhere := data[1].(readyData)
	nowhere.MarkerAddress = 0
	f.Add(append(stream(1), frame(2, "workload-ready", nowhere)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		out := readTestStatuses(raw, c)
		// each status needs the one before it, and a stream ends in one way
		if out.Ready != nil && out.Configured == nil || out.Returned != nil && out.Ready == nil || out.Cleaned != nil && (out.Returned == nil || out.Failed != nil) {
			t.Fatalf("statuses out of order: %+v", out)
		}
		if out.EOF == (out.Err != nil) || out.Independent && out.Err == nil {
			t.Fatalf("the stream ends with EOF %v and %v", out.EOF, out.Err)
		}
		if out.Ready != nil && (out.Ready.MarkerAddress == 0 || out.Ready.SelectedCount != 3) {
			t.Fatalf("ready with %+v", out.Ready)
		}
		if out.Err == nil && out.Returned != nil && !validReturned(*out.Returned, c.Checkpoint, out.Ready) {
			t.Fatalf("returned with %+v", out.Returned)
		}
		r, seq := bytes.NewReader(raw), uint64(0)
		for i, taken := range []bool{out.Configured != nil, out.Ready != nil, out.Returned != nil, out.Cleaned != nil, out.Failed != nil} {
			if !taken {
				continue
			}
			seq++
			var s statusEnvelope
			body, err := readFrame(r, maxStatusBytes)
			if err != nil || json.Unmarshal(body, &s) != nil || s.Seq != seq || s.Type != kinds[i] {
				t.Fatalf("status %d is taken as %s from %s: %v", seq, kinds[i], body, err)
			}
		}
		if out.Err == nil && r.Len() != 0 {
			t.Fatalf("%d bytes are accepted after the final status", r.Len())
		}
	})
}

func FuzzIPCOracle(f *testing.F) {
	good := oracleTestWire()
	f.Add([]byte{}, uint8(0), []byte{})
	f.Add([]byte{}, uint8(1), []byte{})
	f.Add([]byte{}, uint8(0), []byte{0})
	f.Add([]byte{2}, uint8(0), []byte{})
	f.Add(append(bytes.Clone(good[:40]), good[4:36]...), uint8(0), []byte{})
	f.Fuzz(func(t *testing.T, head []byte, cut uint8, tail []byte) {
		raw := bytes.Clone(good)
		copy(raw, head)
		raw = append(raw[:max(0, len(raw)-int(cut))], tail...)
		o := readOracle(bytes.NewReader(raw))
		defer o.release()
		want := len(raw) == 4*36
		for i := 0; want && i < 4; i++ {
			at := raw[i*36 : (i+1)*36]
			want = bytes.Equal(at[:4], good[i*36:i*36+4])
			for j := range i {
				want = want && !bytes.Equal(at[4:], raw[j*36+4:(j+1)*36])
			}
		}
		if want != (o.Err == nil) {
			t.Fatalf("%x: %v", raw, o.Err)
		}
		for i, b := range o.Patterns[:4] {
			if o.Err == nil && !bytes.Equal(b.Bytes(), raw[i*36+4:(i+1)*36]) {
				t.Fatalf("pattern %d is not the one sent", i)
			}
		}
	})
}
