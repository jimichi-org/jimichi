//go:build !linux || race || asan || msan

package memscan

import "errors"

const Available = false

func scan([]*Secret, bool) (found []int, guards int, err error) {
	return nil, 0, errors.New("memscan: needs linux without the race detector, whose shadow memory it would read")
}
