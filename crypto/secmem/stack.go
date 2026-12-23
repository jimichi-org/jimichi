package secmem

import "runtime"

const stackErased = 4 << 10

// EraseStack zeroes the 4 KiB of stack below its caller, where the frames of
// the calls the caller made were. Called before such a call too, it makes the
// stack grow first: a growth in the middle would leave the frames in the old
// stack, which nothing erases
//
//go:noinline
func EraseStack() {
	var frame [stackErased]byte
	clear(frame[:])
	runtime.KeepAlive(&frame)
}
