package authentication

import (
	"math"
	"testing"
	"time"
)

func TestSessionLifetimePolicy(t *testing.T) {
	const day = 24 * time.Hour
	policy := func(idle, lifetime int64) SignInPolicy {
		p := DefaultSignInPolicy()
		p.SessionIdleTTLSeconds, p.SessionMaxTTLSeconds = &idle, &lifetime
		return p
	}
	if p := DefaultSignInPolicy(); p.SessionIdle() != day || p.SessionMax() != day || p.Validate() != nil {
		t.Fatalf("default = %v / %v, %v", p.SessionIdle(), p.SessionMax(), p.Validate())
	}
	if p := (SignInPolicy{}); p.SessionIdle() != day || p.SessionMax() != day {
		t.Fatalf("unset = %v / %v", p.SessionIdle(), p.SessionMax())
	}
	for _, ok := range [][2]int64{{3600, 3600}, {30 * 86400, 90 * 86400}, {86400, 86400}} {
		if err := policy(ok[0], ok[1]).Validate(); err != nil {
			t.Errorf("refused %v: %v", ok, err)
		}
	}
	for _, bad := range [][2]int64{{0, 86400}, {-1, 86400}, {3599, 86400}, {30*86400 + 1, 90 * 86400}, {86400, 90*86400 + 1}, {86400, 3600}, {86400, 0}, {3600, math.MaxInt64}, {math.MaxInt64, math.MaxInt64}} {
		if policy(bad[0], bad[1]).Validate() == nil {
			t.Errorf("accepted %v", bad)
		}
	}

	now := time.Now()
	long := policy(30*86400, 90*86400)
	for name, tc := range map[string]struct{ got, want time.Time }{
		"idle window":                {long.RefreshExpiry(now, now, now.Add(90*day)), now.Add(30 * day)},
		"never past the session":     {long.RefreshExpiry(now, now.Add(-80*day), now.Add(10*day)), now.Add(10 * day)},
		"raising extends no session": {long.RefreshExpiry(now, now, now.Add(day)), now.Add(day)},
		"lowering shortens":          {policy(7*86400, 30*86400).RefreshExpiry(now, now.Add(-40*day), now.Add(50*day)), now.Add(-10 * day)},
	} {
		if !tc.got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", name, tc.got, tc.want)
		}
	}
}
