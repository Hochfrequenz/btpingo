package btpingo

import (
	"context"
	"errors"
)

// StatusClientClosedRequest is the non-standard status 499 ("client closed
// request") that nginx introduced for a request whose client went away
// before the response was written. No client ever receives it: it exists
// for the access log and metrics, so a disconnect is not counted as a 5xx.
const StatusClientClosedRequest = 499

// IsClientGone reports whether err is the consequence of the client having
// gone away: err wraps [context.Canceled] AND ctx, the request's own
// context, is itself cancelled. Pass the request context of the request you
// are answering (r.Context(), c.Request.Context(), huma's ctx), not a
// detached or background one.
//
// Both conditions are required:
//
//   - A [context.Canceled] while ctx is still alive came from somewhere
//     else: an upstream that cancelled, or a shared call (singleflight)
//     whose leader's client left while this request still waits for an
//     answer. That is an upstream error and must be reported as one.
//   - A cancelled ctx with an err that does not wrap [context.Canceled] is
//     a real failure that merely raced the disconnect; it is not
//     reclassified.
//
// [context.DeadlineExceeded] is never "client gone": a deadline is a
// timeout and stays one, even if the client has also left.
//
// net/http cancels a request's context when the client closes the
// connection (or the HTTP/2 stream), which is the case this targets. On
// HTTP/1.1 it notices only once the request body has been read to the end;
// a client that leaves while the body is still being read shows up as a
// body read error, not as a cancelled context. A
// server that cancels request contexts itself, for example through
// http.Server.BaseContext on shutdown, makes those requests look gone too.
func IsClientGone(ctx context.Context, err error) bool {
	if err == nil || ctx == nil {
		return false
	}
	return errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled)
}
