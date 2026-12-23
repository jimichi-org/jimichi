//go:build !linux || !amd64

package keymem

import "context"

func Run(_ context.Context, c Config) (Report, error) {
	if e := c.validate(); e != nil {
		return Report{}, e
	}
	r := newReport(c)
	for i := range r.Trials {
		r.Trials[i].terminal("unsupported_platform")
	}
	_ = r.finish()
	return r, errControllerFailed
}

func RunStretch(_ context.Context, c Config) (StretchReport, error) {
	if e := c.validate(); e != nil {
		return StretchReport{}, e
	}
	r := newStretchReport(c)
	for i := range r.Trials {
		r.Trials[i].fail("unsupported_platform")
	}
	_ = r.finish()
	return r, errControllerFailed
}

func RunE2E(_ context.Context, c Config) (E2EReport, error) {
	if e := c.validate(); e != nil {
		return E2EReport{}, e
	}
	r := newE2EReport(c)
	for i := range r.Trials {
		r.Trials[i].fail("unsupported_platform")
	}
	_ = r.finish()
	return r, errControllerFailed
}

func MaybeRunChild(args []string) (bool, int) {
	if len(args) > 0 && (args[0] == privateArg || args[0] == stretchArg || args[0] == e2eArg) {
		return true, 2
	}
	return false, 0
}
