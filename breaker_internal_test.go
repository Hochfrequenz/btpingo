package btpingo

import (
	"testing"
	"time"
)

func Test_LogonBreaker_CallTimeoutFallback(t *testing.T) {
	unset := NewLogonBreaker()
	if got := unset.timeoutOr(30 * time.Minute); got != 30*time.Minute {
		t.Fatalf("unset breaker under a Service: %v, want the Service's timeout", got)
	}
	if got := unset.timeoutOr(0); got != DefaultOnPremiseTimeout {
		t.Fatalf("unset breaker alone: %v", got)
	}
	set := NewLogonBreaker(WithBreakerCallTimeout(time.Minute))
	if got := set.timeoutOr(30 * time.Minute); got != time.Minute {
		t.Fatalf("explicit timeout must win: %v", got)
	}
}
