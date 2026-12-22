// Package btpingo (BTPinGo) is a Go client for the SAP BTP Cloud
// Foundry runtime: XSUAA JWT validation, Destination-service lookup,
// and on-premise calls through the Connectivity proxy / Cloud
// Connector. Around that it provides pluggable destination-level
// authenticators, a typed API error envelope with request-ID
// correlation, and transparent CSRF handshaking for mutating calls.
//
// This package is framework-neutral and does not import Gin. A
// Gin-based service additionally imports
// github.com/hochfrequenz/btpingo/ginpingo for the Gin middleware and
// handlers (JWT validation, request ID, scope enforcement, the error
// writer, and a generic proxy handler); a huma or other non-Gin
// service uses this package's context helpers directly and never
// needs that subpackage. A service with connect-go (gRPC, gRPC-Web,
// Connect) handlers imports
// github.com/hochfrequenz/btpingo/grpcpingo for the matching net/http
// middleware; this package imports neither connect-go nor gin.
//
// # API surface
//
// ## Service & on-prem plumbing
//
//   - [Service], [NewService]
//   - [*Service.CallOnPremise], [*Service.CallOnPremiseMutating]
//   - [OnPremCaller]                — interface handlers should depend on for reads, whatever the HTTP verb
//   - [OnPremMutator]               — interface handlers should depend on for writes (CSRF)
//   - [*Service.Authenticators]     — registry accessor for startup wiring of SSO / PP / …
//   - [*Service.OnPremResponseSizeLimit] — the effective response-size cap
//   - [NewOnPremiseTransport], [ConnTokenProvider]
//   - [ServiceOption], [WithUserAgent], [WithMgmtTimeout], [WithOnPremiseTimeout],
//     [WithCSRFFetchPath], [WithDestinationCacheTTL], [WithOnPremResponseSizeLimit]
//   - [DefaultOnPremiseTimeout], [DefaultMgmtTimeout], [DefaultUserAgent],
//     [DefaultCSRFFetchPath], [DefaultOnPremResponseSizeLimit]
//
// ## JWT validation & request-scoped context
//
//   - [JWTValidator], [NewJWTValidator], [*JWTValidator.Parse]
//   - [ForwardedUserTokenKey]
//   - [ScopesFromClaims]            — normalises the "scope" claim for a framework adapter
//   - [RequestIDHeader], [RequestIDFromContext], [ContextWithRequestID]
//   - [ValidRequestID], [NewRequestID] — the request-ID validation and generation a
//     framework adapter's request-ID middleware needs
//   - [ContextWithScopes], [ScopesFromContext], [HasScope], [MissingScopeMessage]  — scope reads for handlers with no Gin context
//
// ## Error envelope
//
//   - [ErrorEnvelope], [ErrorDetail], [ErrorCode]
//   - [CodeInvalidRequest], [CodeUnauthorized], [CodeForbidden],
//     [CodeNotFound], [CodeMethodNotAllowed], [CodeRequestTooLarge],
//     [CodeUpstreamUnreachable], [CodeInternal], [CodeSAPLogonRejected]
//   - writers: github.com/hochfrequenz/btpingo/ginpingo.AbortError for gin,
//     github.com/hochfrequenz/btpingo/humapingo for huma (its own
//     validation errors included)
//
// ## Environment / VCAP bindings
//
//   - [Env], [LoadEnv], [*Env.Validate]
//   - [XSUAACredentials], [DestCredentials], [ConnCredentials]
//   - [Destination], [LookupDestination]
//   - [DestinationCache], [NewDestinationCache], [DefaultDestinationCacheTTL]
//
// ## Authenticator registry
//
//   - [AuthenticatorRegistry], [*AuthenticatorRegistry.Register],
//     [*AuthenticatorRegistry.SetFallback], [*AuthenticatorRegistry.Apply]
//   - [DestinationAuthenticator] interface
//   - [DefaultAuthenticators], [NoAuthenticator], [BasicAuthenticator]
//   - [AuthType], [ProxyType]
//   - [AuthNone], [AuthBasic], [AuthPrincipalPropagation], … and [ProxyOnPremise], [ProxyInternet], [ProxyPrivateLink]
//
// ## Tokens
//
//   - [TokenFetcher], [NewTokenFetcher]
//   - [TokenRefreshLeeway]
//
// ## Sentinel errors
//
//   - [ErrNoDestinationBinding], [ErrNoConnectivityBinding], [ErrNoXSUAABinding]
//   - [ErrDestinationNotFound], [ErrNotInCloudFoundry]
//   - [ErrOnPremResponseTooLarge], [ErrOnPremCrossOriginRedirect], [ErrCSRFFetchFailed]
//
// ## Response compression
//
//   - [CompressHandler] — wraps an http.Handler with gzip/zstd response
//     compression and a Content-Length guard; srv.Handler = CompressHandler(router)
//   - [CompressHandlerSkipping] — the same, but path prefixes (a gRPC service) bypass it
//
// ## Readiness
//
//   - [Readiness], [NewReadiness], [*Readiness.ServeHTTP], [*Readiness.Ready],
//     [*Readiness.Invalidate] — a cached, singleflighted /readyz handler for the on-prem chain
//   - [ReadinessOption], [WithReadinessTTL], [WithReadinessProbeTimeout], [WithReadinessGate]
//   - [DefaultReadinessTTL], [DefaultReadinessProbeTimeout]
//
// ## On-prem failure classification
//
//   - [OnPremFailureKind] — typed classifier; stable wire format
//   - [OnPremFailureDestinationNotFound], [OnPremFailureResponseTooLarge],
//     [OnPremFailureTimeout], [OnPremFailureCanceled], [OnPremFailureTransport],
//     [OnPremFailureSAPClientConflict], [OnPremFailureLogonRejected],
//     [OnPremFailureCSRFFetchFailed]
//   - [ClassifyOnPremError] — (kind, detail) for error envelopes (err path)
//   - [RecommendedStatus], [StatusClientClosedRequest] — recommended HTTP status per kind
//   - [Origin401], [Origin401Kind] ([Origin401None], [Origin401OnPrem], [Origin401Proxy]) —
//     where a 401 response came from (response path, heuristic)
//   - [WithRetry401] — switch off the single replay after a 401
//   - [WithSAPClient], [ErrSAPClientConflict] — send sap-client on every
//     on-prem request to a destination, CSRF fetch included
//   - [OnPremNon2xxDetail] — stable detail string for the non-2xx-from-SAP path
//   - [IsClientGone], [StatusClientClosedRequest] — a Canceled error from a
//     client that disconnected, which is not an error to log or a 5xx to count
//
// ## Logon breaker
//
//   - [LogonBreaker], [NewLogonBreaker], [WithLogonBreaker], [*Service.LogonBreaker]
//   - [*LogonBreaker.Wrap], [*LogonBreaker.Guard], [*LogonBreaker.Gate], [*LogonBreaker.Paused], [*LogonBreaker.State]
//   - [LogonGate] — what a readiness check needs
//   - [BreakerOption], [WithBreakerInterval], [WithBreakerLatchAfter], [WithBreakerVerdict],
//     [WithBreakerNow], [WithBreakerCallTimeout]
//   - [Verdict], [DefaultVerdict], [PeekBody], [BreakerState]
//   - [ErrLogonRejected], [ErrLogonUnverified], [OnPremFailureLogonRejected], [CodeSAPLogonRejected]
//   - [DefaultBreakerInterval], [DefaultBreakerLatchAfter], [BreakerProbeRetryCap]
//
// # Conservative retries
//
// [Retry] wraps read-only calls with [RetryPolicy]: by default, at most two
// attempts separated by a jittered 100–200ms wait. [Retryable] permits only
// plain transport errors and HTTP 502/503 (for a failed CSRF token fetch,
// the fetch's own status). Timeouts and HTTP 504 are excluded
// because another attempt doubles latency and adds load to an already slow
// upstream. Cancellation, missing destinations, oversized responses, a CSRF
// token fetch ([ErrCSRFFetchFailed]) answered other than 502/503, and all
// other statuses (including 401/403) are returned without retrying. The
// service's existing credential and CSRF retries are unchanged.
//
// Use [RetryMutating] for writes: it makes only one attempt unless
// RetryPolicy.Idempotent is explicitly true. A transport failure may happen
// after a mutation was applied; buffering its body does not make replay safe.
// The callback must rebuild any request body on every attempt and honor its
// context. Retry closes discarded response bodies; callers close the final
// body. RetryPolicy.Clock accepts an After(time.Duration) channel clock for
// tests without real sleeps.
//
// Retry does not parse application error codes or consume response bodies.
// Application failures returned under statuses other than 502/503 are not
// retried. Callers with application-specific failure signals must handle
// those before opting into a retry; they must not present them as plain
// transport errors.
//
// When the decision depends on the response body, use [RetryDo] (and
// [RetryMutatingDo] for writes, with the same Idempotent opt-in): the
// callback makes the call, reads and closes the body itself, captures what
// it needs, and returns (retry bool, err error). Backoff, jitter, Clock and
// context handling are those of Retry, and the final error is returned
// unchanged. Never ask for a retry after a timeout or an HTTP 504, whatever
// the body says.
//
// # Domain error codes
//
// The built-in [ErrorCode] values cover what this module's own middleware
// produces. A service declares the codes of its own domain as constants of
// type [ErrorCode] in its own package and passes them to the writer like
// any built-in code:
//
//	const CodeInvoiceLocked btpingo.ErrorCode = "invoice_locked"
//
//	ginpingo.AbortError(c, http.StatusConflict, CodeInvoiceLocked, "invoice is locked", nil)
//	return nil, humapingo.Error(ctx, http.StatusConflict, CodeInvoiceLocked, "invoice is locked")
//
// Rules, because clients switch on code:
//
//   - lowercase snake_case, like the built-in codes;
//   - stable once released: renaming or removing a code is a breaking
//     change of the service's API;
//   - never reuse a built-in name for a different meaning. A domain code
//     says what the client should do differently from the built-in code of
//     the same status (for example 409 invoice_locked "wait and retry"
//     against 409 invoice_archived "give up on this invoice").
//
// There is no global registry of codes, on purpose: a package-level
// registry would need init-order and concurrency rules for no gain. Keep
// the service's codes together in one list, and have the service's tests
// assert that every code a handler emits is in it (ExampleErrorCode
// shows the list and the check).
//
// # Test doubles (btpingotest)
//
// The subpackage [github.com/hochfrequenz/btpingo/btpingotest] is for tests
// and local mocks only and must never be imported by production code; a CI
// guard fails if a library package does. It offers two parts:
//
//   - HandlerCaller, an [OnPremCaller] and [OnPremMutator] that serves an
//     http.Handler behind a loopback server and behaves like
//     [Service.CallOnPremise] where a caller can see it (destination name,
//     path rules, header filtering, redirects, 401 retry, CSRF handshake,
//     response size limit, context), with injectable transport failures;
//   - XSUAA, a mock XSUAA http.Handler serving /token_keys and /oauth/token
//     (client_credentials, with scope narrowing), with Credentials and
//     MintToken, so the real [JWTValidator] and ginpingo.JWT can run against
//     it. Its tokens carry aud = caller client ID plus scope namespaces, so a
//     foreign client's token fails the validator's audience check (a suspected
//     production limitation, not verified against a real XSUAA).
package btpingo
