package metrics_test

import (
	"math"
	"sort"
	"testing"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

type bootstrapCase struct {
	name      string
	scores    []metrics.Score
	flows     int
	resamples int
	seed      int64
}

func bootstrapCases() []bootstrapCase {
	ties := make([][]float64, 5)
	for i := range ties {
		ties[i] = make([]float64, 5)
		for j := range ties[i] {
			ties[i][j] = float64((i*3+j*5)%4) / 4
		}
		ties[i][i] += 0.25
	}
	six := make([][]float64, 6)
	for i := range six {
		six[i] = make([]float64, 6)
		for j := range six[i] {
			six[i][j] = math.Round(math.Mod(float64(i*7+j*11)*0.137, 1)*100) / 100
		}
		six[i][i] += 0.2
	}
	brackets := [][]float64{
		{0.9, 0.2, 0.1, 0.3},
		{0.4, 0.3, 0.3, 0.2},
		{0.2, 0.5, 0.6, 0.1},
		{0.3, 0.1, 0.7, 0.7},
	}
	lcg := uint64(12345)
	twenty := make([][]float64, 20)
	for i := range twenty {
		twenty[i] = make([]float64, 20)
		for j := range twenty[i] {
			lcg = lcg*6364136223846793005 + 1442695040888963407
			twenty[i][j] = float64(lcg>>59) / 32
		}
		twenty[i][i] += 0.125
	}
	oneSided := []metrics.Score{
		{Entry: 0, Exit: 0, Value: 0.8, True: true},
		{Entry: 0, Exit: 1, Value: 0.4, True: true},
		{Entry: 1, Exit: 0, Value: 0.5},
		{Entry: 1, Exit: 1, Value: 0.3},
		{Entry: 2, Exit: 0, Value: 0.9},
		{Entry: 2, Exit: 1, Value: 0.1},
	}
	constant := make([][]float64, 4)
	for i := range constant {
		constant[i] = []float64{0.5, 0.5, 0.5, 0.5}
	}
	allTrue := []metrics.Score{{Entry: 0, Value: 0.3, True: true}, {Entry: 1, Value: 0.6, True: true}}
	return []bootstrapCase{
		{"ties", matrixScores(ties), 5, 400, 1},
		{"ties other seed", matrixScores(ties), 5, 1000, 99},
		{"six flows", matrixScores(six), 6, 2000, 7},
		{"brackets", matrixScores(brackets), 4, 10000, 1},
		{"twenty flows", matrixScores(twenty), 20, 3000, 11},
		{"twenty flows other seed", matrixScores(twenty), 20, 500, 12},
		{"two flows", matrixScores([][]float64{{0.5, 0.6}, {0.4, 0.45}}), 2, 300, 3},
		{"two flows perfect", matrixScores([][]float64{{1, 0}, {0, 1}}), 2, 500, 1},
		{"resamples without a class", oneSided, 3, 700, 5},
		{"all tied", matrixScores(constant), 4, 200, 2},
		{"undefined point", allTrue, 2, 100, 1},
		{"one flow", matrixScores([][]float64{{0.7, 0.4}}), 1, 100, 1},
		{"no resamples", matrixScores(ties), 5, 0, 1},
	}
}

// outputs of BootstrapAUC on main before the level became a parameter, so the
// refactor keeps every published interval bit for bit
var bootstrapPinned = map[string][3]uint64{
	"ties":                      {0x3fd0000000000000, 0x3fc3333333333333, 0x3fd6666666666666},
	"ties other seed":           {0x3fd0000000000000, 0x3fc3333333333333, 0x3fd6666666666666},
	"six flows":                 {0x3fe3e93e93e93e94, 0x3fdaaaaaaaaaaaab, 0x3feb05b05b05b05b},
	"brackets":                  {0x3fec000000000000, 0x3fe5000000000000, 0x3ff0000000000000},
	"twenty flows":              {0x3fe66216a2c31955, 0x3fe1e7748d1c3f24, 0x3fea44d907a68d5d},
	"twenty flows other seed":   {0x3fe66216a2c31955, 0x3fe1d9ec1d72a811, 0x3fea18fef24ba86f},
	"two flows":                 {0x3fe0000000000000, 0x0, 0x3ff0000000000000},
	"two flows perfect":         {0x3ff0000000000000, 0x3ff0000000000000, 0x3ff0000000000000},
	"resamples without a class": {0x3fe4000000000000, 0x3fe0000000000000, 0x3fe8000000000000},
	"all tied":                  {0x3fe0000000000000, 0x3fe0000000000000, 0x3fe0000000000000},
	"undefined point":           {0x7ff8000000000001, 0x7ff8000000000001, 0x7ff8000000000001},
	"one flow":                  {0x3ff0000000000000, 0x7ff8000000000001, 0x7ff8000000000001},
	"no resamples":              {0x3fd0000000000000, 0x7ff8000000000001, 0x7ff8000000000001},
}

func TestBootstrapAUCPinned(t *testing.T) {
	for _, c := range bootstrapCases() {
		want, ok := bootstrapPinned[c.name]
		if !ok {
			t.Fatalf("%s: no pinned output", c.name)
		}
		ci := metrics.BootstrapAUC(c.scores, c.flows, c.resamples, c.seed)
		got := [3]uint64{math.Float64bits(ci.Point), math.Float64bits(ci.Low), math.Float64bits(ci.High)}
		if got != want || ci.Method != "bca" {
			t.Fatalf("%s: got %#x %q, want %#x", c.name, got, ci.Method, want)
		}
	}
}

func TestBootstrapAUCLevelWidens(t *testing.T) {
	for _, c := range bootstrapCases() {
		base := metrics.BootstrapAUC(c.scores, c.flows, c.resamples, c.seed)
		wide := metrics.BootstrapAUCLevel(c.scores, c.flows, c.resamples, c.seed, 1-0.05/3)
		if math.Float64bits(wide.Point) != math.Float64bits(base.Point) {
			t.Fatalf("%s: the level moved the point", c.name)
		}
		if math.IsNaN(base.Low) {
			if !math.IsNaN(wide.Low) || !math.IsNaN(wide.High) {
				t.Fatalf("%s: undefined at 0.95 but %+v at the corrected level", c.name, wide)
			}
			continue
		}
		if c.name == "twenty flows" && (wide.Low >= base.Low || wide.High <= base.High) {
			t.Fatalf("%s: the corrected level did not widen [%v, %v]", c.name, base.Low, base.High)
		}
		if wide.Low > base.Low || wide.High < base.High {
			t.Fatalf("%s: [%v, %v] does not contain [%v, %v]", c.name, wide.Low, wide.High, base.Low, base.High)
		}
		same := metrics.BootstrapAUCLevel(c.scores, c.flows, c.resamples, c.seed, 0.95)
		if !near(same.Low, base.Low) || !near(same.High, base.High) {
			t.Fatalf("%s: level 0.95 gave %+v, want %+v", c.name, same, base)
		}
	}
}

func TestBootstrapAUCLevelRejectsLevelOutsideUnitInterval(t *testing.T) {
	scores := []metrics.Score{{Entry: 0, True: true, Value: 1}, {Entry: 1, Value: 0}, {Entry: 2, True: true, Value: 2}, {Entry: 3, Value: -1}}
	for _, level := range []float64{0, -0.5, 1, 1.5, math.NaN()} {
		got := metrics.BootstrapAUCLevel(scores, 4, 100, 1, level)
		if got.Point != 1 || !math.IsNaN(got.Low) || !math.IsNaN(got.High) {
			t.Fatalf("level %v: got %+v, want point 1 and no interval", level, got)
		}
	}
}

// ten flows, row i has +1 at exits i, i+1, ..., i+4 mod 10 and -1 at the other
// five, so every flow holds its positive at +1, four negatives at +1 and five
// at -1. A resample draws ten flows whatever they are: 10 positives at +1, 40
// negatives at +1 and 50 at -1. Of the 10 x 90 = 900 pairs, 10 x 50 = 500 rank
// the positive higher and 10 x 40 = 400 tie for half each, (500 + 200)/900 =
// 7/9 under every resample, so the interval is [7/9, 7/9] at any level and seed.
// This covers the point and the all-tied path, TestBootstrapAUCBCaExact the BCa one
func TestBootstrapAUCKnownAnswer(t *testing.T) {
	m := make([][]float64, 10)
	for i := range m {
		m[i] = make([]float64, 10)
		for j := range m[i] {
			m[i][j] = -1
			if (j-i+10)%10 < 5 {
				m[i][j] = 1
			}
		}
	}
	for _, seed := range []int64{1, 2, 99} {
		for _, ci := range []metrics.Interval{
			metrics.BootstrapAUC(matrixScores(m), 10, 500, seed),
			metrics.BootstrapAUCLevel(matrixScores(m), 10, 500, seed, 1-0.05/3),
		} {
			if !near(ci.Point, 7.0/9) || !near(ci.Low, 7.0/9) || !near(ci.High, 7.0/9) {
				t.Fatalf("seed %d: got %+v, want [7/9, 7/9] around 7/9", seed, ci)
			}
		}
	}
}

// three flows over values 0 and 1. With k flows drawn, a positives at 1 and b
// negatives at 1 among k positives and 2k negatives give AUC
// (a(2k-b) + (ab + (k-a)(2k-b))/2) / 2k^2 = 1/2 + (2a-b)/4k: each flow adds
// s = 2a-b to a sum S and AUC = 1/2 + S/4k, s = 2, 1, -2 for rows 0, 1, 2
//
//	27 equally likely draws of 3 flows, S by multiset (weight): 6 (1), 3 (1),
//	-6 (1), 5 (3), 2 (3), 4 (3), 0 (3), -2 (3), -3 (3), 1 (6)
//	cdf: -6 1/27, -3 4/27, -2 7/27, 0 10/27, 1 16/27, 2 19/27, 3 20/27,
//	4 23/27, 5 26/27, 6 27/27
//	point S = 1, AUC 7/12; z0 = Phi^-1((10 + 6/2)/27) = Phi^-1(13/27) = -0.046436
//	jackknife: without flow 0 S/k = -1/2, AUC 3/8; without 1 0, 1/2; without
//	2 3/2, 7/8; mean 7/12, mean - theta = 5/24, 2/24, -7/24
//	a = (125 + 8 - 343) / (6 (25 + 4 + 49)^1.5) = -35 / 78^1.5 = -0.050807
//	low: z0 + z(0.025) = -2.006400, / (1 - a(-2.006400)) = -2.234150, + z0 =
//	-2.280586, Phi = 0.011287 < 1/27: S = -6, AUC 0
//	high: z0 + z(0.975) = 1.913528, / (1 - a 1.913528) = 1.743975, + z0 =
//	1.697539, Phi = 0.955203 in (23/27, 26/27]: S = 5, AUC 1/2 + 5/12 = 11/12
//	level 0.70, low: z0 + z(0.15) = -1.082869, / (1 - a(-1.082869)) =
//	-1.145915, + z0 = -1.192350, Phi = 0.116562 in (1/27, 4/27]: S = -3, AUC 1/4
//	level 0.70, high: z0 + z(0.85) = 0.989998, / (1 - a 0.989998) = 0.942586,
//	+ z0 = 0.896151, Phi = 0.814914 in (20/27, 23/27]: S = 4, AUC 5/6
//
// at 0.95 the plain percentile 0.975 > 26/27 would read S = 6, AUC 1, and so
// would BCa without acceleration. At 0.70 the plain 0.15 reads S = -2, AUC 1/3,
// and z0 without half the ties, Phi^-1(10/27) = -0.330873, reads S = -6 and 2.
// Every BCa percentile is at least 0.0078 from a cdf step, while with 100000
// resamples the estimated z0 and cdf move it by about 0.001
func TestBootstrapAUCBCaExact(t *testing.T) {
	m := [][]float64{
		{1, 0, 0},
		{1, 1, 0},
		{1, 1, 0},
	}
	s := []int{2, 1, -2}
	const point = 1

	weight := map[int]int{}
	for _, i := range s {
		for _, j := range s {
			for _, k := range s {
				weight[i+j+k]++
			}
		}
	}
	sums := make([]int, 0, len(weight))
	for v := range weight {
		sums = append(sums, v)
	}
	sort.Ints(sums)
	below := 0
	for _, v := range sums {
		if v < point {
			below += weight[v]
		}
	}
	phi := func(x float64) float64 { return 0.5 * math.Erfc(-x/math.Sqrt2) }
	phiInv := func(p float64) float64 { return -math.Sqrt2 * math.Erfcinv(2*p) }
	z0 := phiInv((float64(below) + float64(weight[point])/2) / 27)

	var jack [3]float64
	var mean float64
	for leave := range s {
		jack[leave] = 0.5 + float64(s[0]+s[1]+s[2]-s[leave])/8
		mean += jack[leave] / 3
	}
	var num, den float64
	for _, v := range jack {
		num += math.Pow(mean-v, 3)
		den += math.Pow(mean-v, 2)
	}
	a := num / (6 * math.Pow(den, 1.5))
	if !near(z0, phiInv(13.0/27)) || !near(a, -35/math.Pow(78, 1.5)) {
		t.Fatalf("z0 %v, a %v disagree with the hand computation", z0, a)
	}

	read := func(q, z0, a float64) (auc, margin float64) {
		w := z0 + phiInv(q)
		p := phi(z0 + w/(1-a*w))
		cum := 0
		for _, v := range sums {
			cum += weight[v]
			if c := float64(cum) / 27; p < c {
				return 0.5 + float64(v)/12, math.Min(c-p, p-float64(cum-weight[v])/27)
			}
		}
		return 1, 0
	}
	bounds := func(level, z0, a float64) [2]float64 {
		low, _ := read((1-level)/2, z0, a)
		high, _ := read((1+level)/2, z0, a)
		return [2]float64{low, high}
	}

	levels := []struct {
		level     float64
		low, high float64
	}{
		{0.95, 0, 11.0 / 12},
		{0.70, 1.0 / 4, 5.0 / 6},
	}
	for _, c := range levels {
		for _, q := range []float64{(1 - c.level) / 2, (1 + c.level) / 2} {
			if _, margin := read(q, z0, a); margin < 0.005 {
				t.Fatalf("level %v: percentile for %v within 0.005 of a cdf step", c.level, q)
			}
		}
		if got := bounds(c.level, z0, a); !near(got[0], c.low) || !near(got[1], c.high) {
			t.Fatalf("level %v: exact bounds %v, want [%v, %v]", c.level, got, c.low, c.high)
		}
	}

	for name, v := range map[string][2]float64{
		"percentile":        {0, 0},
		"no acceleration":   {z0, 0},
		"ties not halved":   {phiInv(float64(below) / 27), a},
		"acceleration sign": {z0, -a},
		"bias sign":         {-z0, a},
	} {
		same := true
		for _, c := range levels {
			if got := bounds(c.level, v[0], v[1]); !near(got[0], c.low) || !near(got[1], c.high) {
				same = false
			}
		}
		if same {
			t.Fatalf("%s reads the same bounds as BCa, the case would not catch it", name)
		}
	}

	for _, seed := range []int64{1, 2, 3} {
		for _, c := range levels {
			var ci metrics.Interval
			if c.level == 0.95 {
				ci = metrics.BootstrapAUC(matrixScores(m), 3, 100000, seed)
			} else {
				ci = metrics.BootstrapAUCLevel(matrixScores(m), 3, 100000, seed, c.level)
			}
			if !near(ci.Point, 7.0/12) || !near(ci.Low, c.low) || !near(ci.High, c.high) {
				t.Fatalf("seed %d level %v: got %+v, want [%v, %v] around 7/12", seed, c.level, ci, c.low, c.high)
			}
		}
	}
}
