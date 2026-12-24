package link_test

import (
	"testing"

	"github.com/jimichi-org/jimichi/wire"
)

func TestReadFrameReturnsPadding(t *testing.T) {
	dialled, accepted, _ := pair(t, false)
	go func() {
		_ = dialled.WriteCell(wire.NewPadding())
		_ = dialled.WriteCell(sample(7))
	}()
	for i, padding := range []bool{true, false} {
		var cell wire.Cell
		if err := accepted.ReadFrame(&cell); err != nil {
			t.Fatal(err)
		}
		if cell.IsPadding() != padding {
			t.Fatalf("frame %d: padding %v, want %v", i+1, cell.IsPadding(), padding)
		}
	}
}

func TestClosedTellsWhenTheLinkIsGivenUp(t *testing.T) {
	dialled, accepted, _ := pair(t, false)
	select {
	case <-accepted.Closed():
		t.Fatal("an open link reports its end")
	default:
	}
	_ = accepted.Close()
	_ = accepted.Close()
	<-accepted.Closed()
	var cell wire.Cell
	if err := dialled.ReadCell(&cell); err == nil {
		t.Fatal("read a cell from a closed link")
	}
	<-dialled.Closed()
}
