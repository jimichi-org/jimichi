//go:build !linux || race || asan || msan

package memscan

import "errors"

const Available = false

func (s *Secret) Count() (int, error) {
	return 0, errors.New("memscan: needs linux without the race detector, whose shadow memory it would read")
}
