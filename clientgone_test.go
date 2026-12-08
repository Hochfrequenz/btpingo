package btpingo_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
)

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func Test_IsClientGone(t *testing.T) {
	wrappedCanceled := fmt.Errorf("on-premise call: %w", context.Canceled)
	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"canceled error, cancelled request", cancelledContext(), wrappedCanceled, true},
		{"bare canceled, cancelled request", cancelledContext(), context.Canceled, true},
		{"canceled error, live request (upstream cancelled)", context.Background(), wrappedCanceled, false},
		{"deadline exceeded, cancelled request", cancelledContext(), fmt.Errorf("x: %w", context.DeadlineExceeded), false},
		{"other error, cancelled request", cancelledContext(), errors.New("upstream 503"), false},
		{"nil error, cancelled request", cancelledContext(), nil, false},
		{"nil context", nil, wrappedCanceled, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			then.AssertThat(t, btpingo.IsClientGone(tc.ctx, tc.err), is.EqualTo(tc.want))
		})
	}
}

func Test_IsClientGone_DeadlineExceededContext(t *testing.T) {
	// A request whose own deadline expired is a timeout, not a gone client,
	// even when the error it produced wraps Canceled.
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	<-ctx.Done()
	then.AssertThat(t, btpingo.IsClientGone(ctx, fmt.Errorf("x: %w", context.Canceled)), is.False())
}

// Test_IsClientGone_SingleflightWaiter simulates a cache miss behind
// singleflight (without the package itself): waiters share the leader's call. If the leader's client leaves, the waiter gets
// the leader's Canceled while its own request is still alive. Classified
// with the waiter's own context, that is an upstream error.
func Test_IsClientGone_SingleflightWaiter(t *testing.T) {
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	waiterCtx := context.Background()

	shared := func() error {
		cancelLeader()
		<-leaderCtx.Done()
		return fmt.Errorf("shared on-premise call: %w", leaderCtx.Err())
	}
	err := shared()

	then.AssertThat(t, btpingo.IsClientGone(leaderCtx, err), is.True())
	then.AssertThat(t, btpingo.IsClientGone(waiterCtx, err), is.False())
}
