package btpingo_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
)

// The literal status codes below are intentional: the mapping is
// published guidance and a consumer may rely on it. A change here is a
// behaviour change for every consumer that calls RecommendedStatus.

func Test_RecommendedStatus_PerKind(t *testing.T) {
	cases := []struct {
		kind btpingo.OnPremFailureKind
		want int
	}{
		{btpingo.OnPremFailureDestinationNotFound, 502},
		{btpingo.OnPremFailureResponseTooLarge, 422},
		{btpingo.OnPremFailureTimeout, 504},
		{btpingo.OnPremFailureCanceled, 499},
		{btpingo.OnPremFailureTransport, 502},
		{btpingo.OnPremFailureSAPClientConflict, 500},
		{btpingo.OnPremFailureLogonRejected, 503},
		{btpingo.OnPremFailureCSRFFetchFailed, 502},
	}
	for _, c := range cases {
		t.Run(string(c.kind), func(t *testing.T) {
			then.AssertThat(t, btpingo.RecommendedStatus(c.kind), is.EqualTo(c.want))
		})
	}
}

// The response-too-large status must be a 4xx: the request was valid and
// the remedy (ask for less) is the client's. A 5xx makes it look like an
// outage of the on-prem connection.
func Test_RecommendedStatus_ResponseTooLargeIsClientError(t *testing.T) {
	got := btpingo.RecommendedStatus(btpingo.OnPremFailureResponseTooLarge)
	then.AssertThat(t, got >= 400 && got < 500, is.True())
}

func Test_RecommendedStatus_EmptyKindIsZero(t *testing.T) {
	then.AssertThat(t, btpingo.RecommendedStatus(""), is.EqualTo(0))
}

// An unknown kind (say, one added in a later version and passed through
// a consumer's own switch) falls back to the transport status, matching
// ClassifyOnPremError's default branch.
func Test_RecommendedStatus_UnknownKindIsBadGateway(t *testing.T) {
	then.AssertThat(t, btpingo.RecommendedStatus("some_future_kind"), is.EqualTo(http.StatusBadGateway))
}

// End to end through the classifier: the kind ClassifyOnPremError
// returns for each sentinel maps to the documented status.
func Test_RecommendedStatus_ComposesWithClassifier(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{btpingo.ErrDestinationNotFound, http.StatusBadGateway},
		{btpingo.ErrOnPremResponseTooLarge, http.StatusUnprocessableEntity},
		{context.DeadlineExceeded, http.StatusGatewayTimeout},
		{context.Canceled, 499},
		{errors.New("dial tcp: connection refused"), http.StatusBadGateway},
		{btpingo.ErrCSRFFetchFailed, http.StatusBadGateway},
	}
	for _, c := range cases {
		t.Run(c.err.Error(), func(t *testing.T) {
			kind, _ := btpingo.ClassifyOnPremError(c.err)
			then.AssertThat(t, btpingo.RecommendedStatus(kind), is.EqualTo(c.want))
		})
	}
}

func Test_StatusClientClosedRequest_Is499(t *testing.T) {
	then.AssertThat(t, btpingo.StatusClientClosedRequest, is.EqualTo(499))
}
