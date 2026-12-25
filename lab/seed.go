package lab

import (
	"math/rand"
	"slices"
)

// streams that must not share values, each derived from the run seed
const (
	streamPhases uint64 = iota + 1
	streamGaps
	streamPaths
	// the cover set of cmd/lab draws its training runs and null labels from
	// these; appended, so the values above and every published seed stay
	StreamTraining
	StreamShift
	StreamPermute
	StreamMarkWorkload
	StreamMarkCode
	StreamMarkTarget
	StreamMarkPermutation
	StreamMarkOrder
	StreamNodeModel
	StreamNodeSetup
	StreamNodeGaps
	StreamNodeLifetime
	StreamNodePairOrder
	StreamNodeTraining
	StreamNodePilot
	StreamNodeMain
	StreamNodeBootstrap
	StreamNodePower
	StreamNodeAnonymous
	StreamPerfOrder
	StreamPerfPower
	// the conversation topology: the order of dials and pairings, the phases,
	// the gaps of side A and, in cmd/lab, the order of levels in a repeat
	streamConvOrder
	streamConvPhases
	streamConvGaps
	StreamConvLevels
	// the order of the network profiles inside a block of cmd/lab
	StreamNetOrder
	// the silent flows of a run, the partition the flow distinguisher scores
	// as its null, and in cmd/lab the order of levels in a repeat of a plan
	StreamSilent
	StreamSilentNull
	StreamLevelOrder
	// the moments clients arrive at, with Config.Arrivals
	StreamArrivals
	// the events set: the arrivals, the target and the moment of a run, the
	// order its links are shown to the detectors in, and the modelled lingers
	StreamEvents
	StreamEventView
	StreamEventLinger
	// the flow set of cmd/lab: the order it gives the exits of a run in, the
	// names of the runs of a part and the frames a planted leak moves, drawn from
	// hashes of the traces and no seed
	StreamFlowPermute
	StreamFlowNames
	StreamFlowPlant
	// the moments of the copies in the renewal set of cmd/lab
	StreamStateCopies
)

// Derive mixes the parts into the seed with splitmix64, so neighbouring seeds,
// repeats and flows give unrelated streams; seed+flow would hand repeat r+1
// the schedules of repeat r shifted by one flow
func Derive(seed int64, parts ...uint64) int64 {
	x := uint64(seed)
	for _, p := range parts {
		x = splitmix64(x ^ splitmix64(p))
	}
	return int64(splitmix64(x) >> 1)
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// k of flows drawn from a stream of the seed, in increasing order; the draw
// does not depend on the traffic, so a partition of the flows by it is one of
// the C(flows, k) alike
func PickFlows(seed int64, stream uint64, flows, k int) []int {
	out := rand.New(rand.NewSource(Derive(seed, stream))).Perm(flows)[:k]
	slices.Sort(out)
	return out
}
