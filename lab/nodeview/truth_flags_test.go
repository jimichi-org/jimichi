package nodeview

import "testing"

// the flags of a data record: 00 a message, 01 a dummy, 03 the dummy of a
// responder that asks; anything else stops the capture
func TestTheCaptureLabelsTheFlagsOfARecord(t *testing.T) {
	for _, c := range []struct {
		flags byte
		ok    bool
		dummy bool
	}{
		{0x00, true, false},
		{0x01, true, true},
		{0x03, true, true},
		{0x02, false, false},
		{0x05, false, false},
		{0x80, false, false},
	} {
		p := &privateCapture{dummy: make(map[[32]byte]bool)}
		var plain [371]byte
		plain[0] = c.flags
		tag := keyTag{purpose: "e2e/step/key"}
		tag.context[0] = 1
		p.beforeSeal(tag, nil, plain[:], []byte{3, 0, 0, 0, 0})
		dummy, labelled := p.dummy[tag.context]
		if ok := p.err == ReasonNone; ok != c.ok || labelled != c.ok || dummy != c.dummy {
			t.Fatalf("flags %02x: reason %v, labelled %v, dummy %v", c.flags, p.err, labelled, dummy)
		}
		if !c.ok && p.err != ReasonLabel {
			t.Fatalf("flags %02x: reason %v, want the label one", c.flags, p.err)
		}
	}
}
