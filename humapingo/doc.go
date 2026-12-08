// Package humapingo is the huma (github.com/danielgtaylor/huma/v2)
// adapter for btpingo's error envelope: it makes a huma API answer every
// error, its own validation errors included, as [btpingo.ErrorEnvelope]
// under application/json, with request_id filled from the request
// context, so huma routes and gin routes ([github.com/hochfrequenz/btpingo/ginpingo.AbortError]) speak one
// error shape. Without it huma answers its own errors as RFC 9457
// application/problem+json with no request_id, which is exactly the
// error (a 422 on a bad parameter) a user is most likely to file a
// ticket about.
//
// The core package and ginpingo do not import huma; only this package
// does, and a CI guard keeps it that way.
//
// # API surface
//
//   - [Install], [InstallOption], [WithStatusCode] — replace huma's error
//     constructors once per process
//   - [Error] — the one-call constructor for handlers: status, code and
//     user-safe message, request_id read from the handler's ctx
//   - [NewError] — the same with an explicit request ID
//   - [ErrorResponse] — the error type; embeds [btpingo.ErrorEnvelope]
//   - [CodeForStatus] — the default status → code mapping for errors huma
//     raises itself
//
// # Usage
//
//	func main() {
//		humapingo.Install() // before huma.NewAPI / the first huma.Register
//
//		r := gin.New()
//		r.Use(ginpingo.RequestID())
//		api := humagin.New(r, huma.DefaultConfig("My API", "1.0.0"))
//		huma.Register(api, op, func(ctx context.Context, in *Input) (*Output, error) {
//			if locked {
//				return nil, humapingo.Error(ctx, http.StatusConflict, CodeInvoiceLocked, "invoice is locked")
//			}
//			...
//		})
//	}
//
// # Install is process-global
//
// huma's two error constructors, huma.NewError and
// huma.NewErrorWithContext, are package-level variables. [Install]
// assigns both, so it affects every huma API in the process, and the
// assignment is an unsynchronised write that huma's request goroutines
// read. Hence:
//
//   - Call it from main (or a test's TestMain), before the first
//     huma.Register: huma calls huma.NewError at registration to derive
//     the error schema and content type it publishes in the OpenAPI
//     document. An API registered before Install publishes
//     application/problem+json while the server sends the envelope.
//   - Never call it after the server starts serving. It runs at most once
//     per process (sync.Once), so a later call cannot race, but its
//     options are then ignored: the first call's options win. Install
//     returns false for such a call and logs it at INFO if it passed
//     options.
//   - Do not assign huma.NewError or huma.NewErrorWithContext anywhere
//     else in the same process.
//
// Why both variables and nothing else: huma.NewError has no context, so it
// cannot fill request_id; huma.NewErrorWithContext is what huma's core uses
// for the errors it writes itself (request validation, body read failures,
// the fallback for a handler's plain error) and receives the request
// context. Errors raised through huma.NewError, such as the 412 of huma's
// conditional package, get the envelope with an empty request_id.
// huma.Config.Transformers is no alternative: a transformer runs after the
// Content-Type has been chosen, so the body would become the envelope but
// still go out as application/problem+json.
//
// # request_id comes from the request context
//
// The ID is [btpingo.RequestIDFromContext] of the request context, the
// value a request-ID middleware such as [github.com/hochfrequenz/btpingo/ginpingo.RequestID] put there and
// wrote to the X-Request-Id response header. Without such a middleware
// request_id is omitted.
//
// huma's own helpers (huma.Error404NotFound, huma.Error422UnprocessableEntity
// and the rest) go through huma.NewError, which has no context: returned
// from a handler, they produce the envelope with an EMPTY request_id.
// Return [Error] from handlers instead.
//
// # Nothing of an error's text reaches the client
//
// huma's default constructor copies errs[i].Error() into the response
// body, so huma.Error500InternalServerError("x", err) leaks err's text.
// The installed constructors never stringify an error: they fold only the
// structured fields of huma.ErrorDetail values (location, message, the
// value the caller sent) into the envelope's message, for example
//
//	validation failed: query.limit: expected number >= 1 (got 0)
//
// An echoed value is capped, and a value located at "body" (huma's copy of
// the whole request body on a decode failure) is not echoed at all. The
// errors kept from the client are logged once at ERROR ("api error", with
// status, code and request_id), so the request_id of a 500 leads to its
// cause.
//
// # Resolvers
//
// A huma Resolver may return [Error] (with ctx.Context()); the response
// then carries the resolver's status, code and message. A resolver's plain
// error (errors.New("start must be before end")) is not shown to the client
// and is logged at ERROR, unlike with huma's default: return a
// *huma.ErrorDetail for text the client should read.
//
// # OpenAPI schema names
//
// The error types appear in the OpenAPI document as the schemas
// "ErrorResponse" and "ErrorDetail" (huma's default namer uses the Go type
// name). An API that registers a different type of the same name panics at
// huma.Register with "duplicate name". That includes huma's own
// huma.ErrorDetail and huma.ErrorModel in an operation's body. Rename your
// type, or, for huma's types, give the API's registry a custom namer
// (huma.NewMapRegistry with a namer that qualifies by package).
//
// # Status codes
//
// [ErrorResponse] carries its status unexported, so it reaches huma
// through GetStatus and never appears in the body. Errors huma raises
// itself get their code from [CodeForStatus]; [WithStatusCode] adds or
// overrides mappings, for example a domain code for 429.
//
// # Related: huma.DefaultConfig adds a $schema link
//
// huma.DefaultConfig's CreateHooks add a SchemaLinkTransformer, which puts
// a "$schema" URL derived from the request host (or X-Forwarded-Host) into
// every struct response body, [ErrorResponse] bodies included, and sets a
// Link header. With it, an error body is the envelope plus a "$schema"
// key. A service whose bodies must be exactly the envelope, or
// byte-identical across deployments, removes it with cfg.CreateHooks = nil.
//
// # Domain error codes
//
// See the package documentation of [btpingo] ("Domain error codes") for
// declaring codes of your own; [Error] accepts any [btpingo.ErrorCode].
package humapingo
