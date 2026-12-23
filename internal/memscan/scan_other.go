//go:build !linux || race || asan || msan

package memscan

import "errors"

const Available = false

var errUnavailable = errors.New("memscan: needs linux without the race detector, whose shadow memory it would read")

func (s *Secret) Count() (int, error) { return 0, errUnavailable }

func (s *Secret) Scan() (found, guards int, err error) { return 0, 0, errUnavailable }
