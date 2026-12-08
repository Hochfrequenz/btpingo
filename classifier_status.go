package btpingo

import "net/http"

// RecommendedStatus returns the HTTP status this package recommends for an
// on-prem failure of the given kind, as returned by [ClassifyOnPremError].
// It is guidance, not enforcement: nothing in this package calls it, and a
// service is free to answer differently. It exists so that every service
// does not have to decide again, and so that services built on this
// package agree with one another.
//
// The recommended mapping, with the log level that goes with it:
//
//	Kind                    Status                     Log level
//	destination_not_found   502 Bad Gateway            ERROR
//	response_too_large      422 Unprocessable Entity   INFO
//	timeout                 504 Gateway Timeout        ERROR
//	canceled                499 (client closed)        INFO
//	transport_error         502 Bad Gateway            ERROR
//	sap_client_conflict     500 Internal Server Error  ERROR
//	logon_rejected          503 Service Unavailable    ERROR
//	csrf_fetch_failed       502 Bad Gateway            ERROR
//
// Why each row:
//
//   - destination_not_found is a deployment misconfiguration (a destination
//     missing in the subaccount). The client cannot fix it, and it is not
//     the service's own fault either: the upstream leg is broken, so 502.
//
//   - response_too_large is a 4xx, not a 502. The request was valid and
//     the on-prem system answered it; it is this request's answer that is
//     larger than the deployment's cap ([*Service.OnPremResponseSizeLimit]).
//     The remedy (ask for less: a smaller page, fewer fields) is the
//     client's, and a 502 would make it indistinguishable from a Cloud
//     Connector outage. Pair the 422 with a service-specific error code and
//     a message that names the remedy; the classifier's own detail string
//     cannot, because only the service knows which levers its API has.
//     Log at INFO: nothing is broken.
//
//   - timeout means a deadline on some leg of the call ran out: the
//     on-prem request itself, or the token fetch or destination lookup
//     before it, so 504. Clients should back off rather than retry
//     immediately: when it was the on-prem leg, the on-prem side usually
//     keeps running the abandoned work. (A network timeout that does not
//     wrap context.DeadlineExceeded, e.g. some dial timeouts, classifies
//     as transport_error and so gets 502.)
//
//   - canceled means the caller's context was cancelled, normally because
//     the client hung up. Nobody reads the status; 499 is for the access
//     log. Log at INFO and, where the framework allows, write no body.
//     A cancellation of a context the service itself owns while the
//     client is still connected is a different event; treat it as the
//     service's own bug, not as this row.
//
//   - transport_error covers everything else the on-prem leg can fail with
//     (connectivity proxy, Cloud Connector, TLS, DNS, a cross-origin
//     redirect), so 502.
//
//   - sap_client_conflict means the service's own code put a sap-client
//     into a call on a destination configured with [WithSAPClient]: a bug
//     in the service, not in the request and not upstream, so 500. Nothing
//     was sent to the on-prem system. (ginpingo.ProxyHandler answers 400
//     instead: there the conflicting header comes from its caller.)
//
//   - logon_rejected means a [LogonBreaker] refused the call after the
//     on-prem system rejected the destination's logon; nothing was sent.
//     The service cannot serve until an operator fixes the destination
//     credentials, unlocks the user and, if the breaker latched, restarts
//     the app, so 503, with [CodeSAPLogonRejected] rather than
//     upstream_unreachable because the remedy is not "retry later". Log at
//     ERROR: it needs an operator. ([ErrLogonUnverified] classifies as
//     transport_error, 502: nothing is known about the logon yet.)
//
//   - csrf_fetch_failed means [Service.CallOnPremiseMutating]'s token fetch
//     was answered with a non-2xx status or without a token, so the
//     mutating request was not executed. Like destination_not_found it is
//     a deployment problem on the upstream leg (a fetch path the node
//     does not serve, a node that issues no token, a fetch that lands in
//     the wrong client or is rejected with 401), which the client cannot
//     fix: 502 with [CodeUpstreamUnreachable]. Log at ERROR.
//
// The error code that goes in the envelope is the service's choice:
// [CodeUpstreamUnreachable] fits all three 502 rows. For 504 and 422, consumers
// in practice define their own codes (for example "upstream_timeout" and
// "response_too_large", the latter matching the kind's own wire string).
//
// The canceled row ([StatusClientClosedRequest], INFO) is what
// [github.com/hochfrequenz/btpingo/ginpingo.AbortError] already does for a
// client that went away (see [IsClientGone]). The response_too_large row
// is not: AbortError logs every other non-nil error at ERROR, so log that
// one at INFO yourself and pass a nil error to AbortError.
//
// The non-2xx path (the on-prem system answered, with an error status) is
// not covered here: see [OnPremNon2xxDetail].
//
// RecommendedStatus returns 0 for the empty kind (which [ClassifyOnPremError]
// returns for a nil error), and 502 for a kind it does not know, matching
// the classifier's own default branch. Guard against the 0 before passing
// the result to a response writer: net/http panics on WriteHeader(0).
func RecommendedStatus(kind OnPremFailureKind) int {
	switch kind {
	case "":
		return 0
	case OnPremFailureResponseTooLarge:
		return http.StatusUnprocessableEntity
	case OnPremFailureTimeout:
		return http.StatusGatewayTimeout
	case OnPremFailureCanceled:
		return StatusClientClosedRequest
	case OnPremFailureSAPClientConflict:
		return http.StatusInternalServerError
	case OnPremFailureLogonRejected:
		return http.StatusServiceUnavailable
	case OnPremFailureCSRFFetchFailed:
		return http.StatusBadGateway
	default:
		// OnPremFailureDestinationNotFound, OnPremFailureTransport and
		// any kind added later that a caller has not yet learned.
		return http.StatusBadGateway
	}
}
