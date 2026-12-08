// Package ginpingo provides Gin adapters for btpingo: middleware and
// handlers that wrap the framework-neutral core in
// github.com/hochfrequenz/btpingo with Gin's *gin.Context. Import this
// package only from a Gin-based service; huma or other non-Gin
// services use the core package's context helpers directly
// ([btpingo.ScopesFromContext], [btpingo.HasScope],
// [btpingo.RequestIDFromContext]) and never need this one.
//
// # API surface
//
//   - [JWT]              — Gin middleware enforcing a valid JWT on Authorization: Bearer
//   - [ClaimsContextKey] — the Gin context key JWT stashes claims under, read by RequireScope
//   - [RequestID], [RequestIDContextKey] — request-ID middleware and its Gin context key
//   - [MaxBodySize], [DefaultMaxBodyBytes] — per-request body size cap
//   - [BindStrictJSON], [WithMaxBytes], [WithDisallowUnknownFields] — strict, size-limited JSON decoding
//   - [RequireScope]     — aborts with 403 unless the validated JWT carries a scope
//   - [AbortError]       — the single blessed writer for error responses
//   - [ProxyHandler]     — Gin pass-through handler for a generic proxy route
//
// # Gone clients
//
// A client that disconnects cancels the request context, and the on-prem
// call in flight returns an error wrapping [context.Canceled]. [AbortError]
// recognises this with [btpingo.IsClientGone]: it logs one INFO
// `client disconnected` line instead of an ERROR, records status 499
// ([btpingo.StatusClientClosedRequest]) for the access log, and writes no
// body. Handlers therefore pass such errors to AbortError unchanged.
//
// huma handlers have no AbortError: huma writes a body for every returned
// error. Call [btpingo.IsClientGone] with the handler's ctx before logging
// an error, and discard the write in a response-writer wrapper if the 5xx
// in the access log matters.
package ginpingo
