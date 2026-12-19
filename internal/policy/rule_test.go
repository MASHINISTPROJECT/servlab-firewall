package policy

import "testing"

func TestParseRateLimit(t *testing.T) {
	count, window, err := ParseRateLimit("10/min")
	if err != nil || count != 10 || window != 60 {
		t.Fatalf("got %d/%d, err=%v", count, window, err)
	}
}
func TestRateLimitOnlyOnAllow(t *testing.T) {
	r := Rule{Group: Input, Action: Drop, RateLimit: "5/sec"}
	if err := r.Validate(); err == nil {
		t.Fatal("expected drop rate-limit to be rejected")
	}
}
