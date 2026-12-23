package link

import "syscall"

// what a write returns once the neighbour has closed the connection
var peerEnds = [...]error{syscall.WSAECONNABORTED, syscall.WSAECONNRESET}
