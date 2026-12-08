# BTPinGo 🐧

![Unittests](https://github.com/hochfrequenz/btpingo/actions/workflows/test.yml/badge.svg)
![coverage](https://github.com/hochfrequenz/btpingo/actions/workflows/coverage.yml/badge.svg)
![golangci-lint](https://github.com/hochfrequenz/btpingo/actions/workflows/golangci-lint.yml/badge.svg)

A Go client for apps on **SAP BTP Cloud Foundry** that call an **on-premise SAP system**. It covers:

- **XSUAA:** it validates the JWTs your app receives.
- **Destination service:** it looks up the destination by name.
- **Connectivity service and Cloud Connector:** it fetches the Destination-service and Connectivity tokens a call needs and routes the call through the Connectivity proxy. It handles the CSRF handshake for mutating calls and the destination's own authentication.

SAP's Cloud SDK covers this for Java and JavaScript only. Without it, every Go app on BTP rebuilds it.

It ships as three packages:

- **`btpingo`** (this module's root) — the framework-neutral core above. It does not import Gin, so a huma (or other non-Gin) service can depend on it alone.
- **`btpingo/ginpingo`** — Gin middleware and handlers built on the core: JWT validation, request ID, `MaxBodySize`, `BindStrictJSON`, scope enforcement, the error writer, and a generic proxy handler. Import this only from a Gin-based service.
- **`btpingo/grpcpingo`** — the same for gRPC: `net/http` middleware for [connect-go](https://connectrpc.com/) handlers (JWT and scope check, request-size limit, error mapping with `ErrorInfo`). It serves gRPC, gRPC-Web and Connect. Import this only from a service with connect-go handlers.

```sh
go get github.com/hochfrequenz/btpingo
```

## Quick start

```go
ctx := context.Background()
env, err := btpingo.LoadEnv() // VCAP_SERVICES: xsuaa, destination, connectivity
if err != nil {
	log.Fatal(err)
}
svc, err := btpingo.NewService(env,
	btpingo.WithUserAgent("my-service/1.0"),
	btpingo.WithSAPClient("MY_SAP_DESTINATION", "<client>"), // three digits, see below
)
if err != nil {
	log.Fatal(err)
}
validator, err := btpingo.NewJWTValidator(ctx, env.XSUAA)
if err != nil {
	log.Fatal(err)
}

r := gin.New()
r.Use(ginpingo.RequestID())
api := r.Group("/api", ginpingo.JWT(validator))
api.GET("/ping", func(c *gin.Context) {
	resp, err := svc.CallOnPremise(c.Request.Context(), "MY_SAP_DESTINATION",
		http.MethodGet, "/sap/bc/ping", nil, nil)
	if err != nil {
		ginpingo.AbortError(c, http.StatusBadGateway, btpingo.CodeUpstreamUnreachable,
			"on-premise system unreachable", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	c.Status(resp.StatusCode)
})
```

### sap-client

An ICF node logs the user on in the client named by `sap-client`. Without it, the client fixed in the ICF service's logon data decides, otherwise the system's `login/system_client`, which differs from system to system. A wrong client answers 401 when the user does not exist there (it looks like a wrong password) or 200 with real data from the wrong client when it does. Destinations usually carry no client, and btpingo does not read the Destination service's `sap-client` property: set it, or the system default decides.

`btpingo.WithSAPClient(destName, client)` appends `sap-client=<client>` to every on-prem request for `destName`: `CallOnPremise`, `CallOnPremiseMutating`, the CSRF fetch and the 401 replay. `client` must be exactly three digits (`NewService` fails otherwise). Repeat the option for each destination; their clients may differ. The configured client is the only one sent: a call for that destination whose path or headers already carry `sap-client` fails with `ErrSAPClientConflict` before anything is sent (`ClassifyOnPremError` reports it as `sap_client_conflict`, not as a transport error), and `NewService` fails when the option is set and `WithCSRFFetchPath` carries `sap-client`. Destinations without the option are unchanged. `btpingotest.WithSAPClient(client)` does the same for `HandlerCaller`. To verify the client, have the backend report the one it ran in (e.g. `sy-mandt` in a status endpoint).

### 401 handling

On a 401, `CallOnPremise` drops the cached connectivity token and destination. A body-less call is then replayed once with fresh values; a call with a body is not replayed (the next call heals itself). The replay costs a second logon at the SAP system when the destination password is wrong. `btpingo.WithRetry401(false)` returns the first 401 as-is (caches are still dropped); `btpingotest.WithRetry401(false)` does the same for `HandlerCaller`.

`btpingo.Origin401(resp)` tells where a 401 came from, from the headers alone: `Origin401OnPrem` if the response has a `WWW-Authenticate` challenge (the ICF node rejected the credentials), `Origin401Proxy` if it has none (most likely the connectivity proxy rejected btpingo's bearer token, which self-heals), `Origin401None` for any other status. This is a heuristic: it relies on RFC 9110 requiring a challenge on an origin server's 401, and an on-prem system that omits it is reported as `Origin401Proxy`. The proxy's actual answer has not been verified against a live system and must be checked before relying on it; 407 and 403 are not classified. Call `Origin401` on the response before reading or dropping it. Act on a rejected logon (e.g. open a circuit breaker) only on `Origin401OnPrem`.

### Logon breaker (Basic-auth destinations)

With a `BasicAuthentication` destination, ICF checks the technical user's password on every request, and SAP locks the user after `login/fails_to_user_lock` failed logons. The value is set per system (RZ11, and the user's security policy if one is assigned); SAP's documented default is **5** (permissible 1-99), and the counter is reset only by a successful logon, not by time. So after a wrong or rotated password, every call and every readiness probe brings the user closer to the lock.

`btpingo.NewLogonBreaker()` stops calling. Install it with `btpingo.WithLogonBreaker(b)`: every on-prem attempt of the Service then goes through it, including the CSRF token fetch and the call of `CallOnPremiseMutating`, and the 401 replay is switched off (it would cost a second failed logon). `b.Wrap(caller)` decorates any other `OnPremCaller` (`CallOnPremise` only; switch off its own replay). `btpingotest.WithLogonBreaker(b)` does the same for `HandlerCaller`.

States per destination: **unverified** (start; one call at a time until the first verdict, so a burst cannot lock the user before the breaker reacts), **closed**, **open** (after a rejected logon; calls fail fast with `ErrLogonRejected`, one probe per interval, default 15 min; an accepted probe closes it) and **latched** (after `WithBreakerLatchAfter` consecutive rejected probes, default **1**: no probe until restart). Three 401s without a challenge in a row also open it, and one on the probe of an open breaker counts as a rejected probe, in case something strips the challenge. A probe or verifier that learns nothing is not a verdict; the next probe follows after `min(interval, 1m)`. The probe is not cancelled by a client that hangs up.

How an answer is read is a `Verdict`: by default a 2xx is accepted, a 401 is rejected (`Origin401` proxy: counted only as above), everything else, 403 included, teaches nothing. btpingo cannot tell an application's own 403 from a deactivated node's, so `WithBreakerVerdict` lets a product accept any answer carrying its backend's own error body and return `VerdictPaused` for a 403 without one; a pause stops calls like a rejection but never counts towards the latch. `PeekBody` reads an error body without consuming it. A 403 with `X-CSRF-Token: Required` (SAP's routine session-recycled signal) never reaches the hook and never pauses.

Measured on SAP_BASIS 750 and 816 (raw HTTP Basic calls to an ICF node, no Cloud Connector):

| Cause | Answer |
|---|---|
| Wrong password, locked user, unknown client (on 816 also an initial password) | 401, `WWW-Authenticate: Basic realm=...` |
| Missing or wrong `S_ICF` authorization, on a node with an authorization value | 500 with an HTML page, not 403 |
| Inactive ICF node (measured separately, on 750) | 403 without body |
| Valid user without any roles | 200 |

What the connectivity proxy sends when it rejects btpingo's own bearer has not been measured.

**Bounds on failed logons per process start and per app instance** (every instance and every restart has its own budget), with latch L: from startup **1 + L**, or **3 + L** if the challenge is stripped; after a successful logon **N + L** (N = calls in flight when the password went bad), or **3N + L** with stripped challenges, which depend on concurrency and cannot be guaranteed. With the default L = 1 and SAP's default of 5: 2 from startup, 4 with stripped challenges, and N <= 3 mid-traffic stay below it, but a second restart with the same wrong password locks the user. L = 2 reaches 5 on the stripped-challenge path; L >= 3 locks the user from startup. Keep 1 + L (and 3 + L) below the system's value, and fix the destination before restarting. The bounds count answered attempts: a logon that failed at SAP but whose answer was lost (timeout, reset) is not seen as a rejection.

**Before the first verdict**, the next waiting call verifies as soon as the previous verifier learned nothing; only a verifier that ran into the breaker's own call timeout is followed by a short pause (`ErrLogonUnverified`, 502, for `min(interval, 1m)`). So lost answers at startup are not bounded by time. `btpingo.WithBreakerStrictStartup(true)` pauses after **every** verifier that learned nothing (transport error, reset, a status the verdict does not judge, a lone proxy-looking 401, a 403 with `X-CSRF-Token: Required`, a panic, the caller's own deadline), which bounds them to one per `min(interval, 1m)`. The price: any such outcome before the first verdict refuses calls to that destination for up to a minute: a failure that never reached SAP, an ordinary error answer of the application (one invalid request right after start; a `WithBreakerVerdict` that accepts the backend's own error answers avoids this), and a caller whose own deadline is shorter than the breaker's call timeout, e.g. a readiness probe with 1 s. Give the first callers a deadline at least as long as the call timeout when you switch it on.

Handlers map `ErrLogonRejected` (`ClassifyOnPremError` kind `logon_rejected`) to **503** with code `sap_logon_rejected` (`CodeSAPLogonRejected`): the remedy is an operator fixing the destination, unlocking the user and, if latched, restarting the app. `ginpingo.ProxyHandler` does this; `btpingo.RecommendedStatus` returns 503 for that kind; in a huma handler return `humapingo.Error(ctx, http.StatusServiceUnavailable, btpingo.CodeSAPLogonRejected, "...")` when `errors.Is(err, btpingo.ErrLogonRejected)`. `Retry` does not repeat a refused call. A readiness check gates on `b.Gate` (a `func() error`: non-nil while any destination is paused) or `b.Paused(dest)` for one destination (the `LogonGate` interface; `svc.LogonBreaker()` returns the installed breaker, and a nil one never pauses) before its cache and its own probe, and drops a cached "ready" while it is non-nil; once a probe is due it is nil, so the readiness call can be the probe.

With the readiness handler (never as the CF `health-check-type` endpoint: an open breaker would turn into a restart loop, and each restart spends a fresh 1 + L): `btpingo.NewReadiness(probe, btpingo.WithReadinessGate(b.Gate))` answers "not ready" without running the probe while the breaker refuses calls, and once a probe is due its own probe call becomes the breaker's probe (an accepted answer closes the breaker). With `WithSAPClient`, the sap-client conflict check runs before the breaker, so a caller bug never counts as a logon attempt, and every attempt the breaker guards (verifier, probe, CSRF fetch) carries the configured client.

### Gone clients

A client that disconnects cancels the request context, and the on-prem call returns an error wrapping `context.Canceled`. `btpingo.IsClientGone(ctx, err)` reports this: `err` wraps `context.Canceled` and the request's own `ctx` is cancelled. A `Canceled` while the request is still alive (an upstream, or a shared call whose leader's client left) is not "gone", and `context.DeadlineExceeded` never is. `ginpingo.AbortError` applies it: for a gone client it logs one INFO `client disconnected` line instead of an ERROR, records status 499 (`btpingo.StatusClientClosedRequest`) for the access log and writes no body. huma handlers call `IsClientGone` themselves.

Handlers should depend on the `OnPremCaller` (reads) or `OnPremMutator` (writes with CSRF) interface, not on `*Service`. Then a test can pass a one-method fake.

Choose the interface by the call's effect, not by its HTTP verb. A POST that only reads, for example because its input does not fit in a URL, goes through `CallOnPremise`: it accepts any method and body and runs no CSRF handshake. `CallOnPremiseMutating` always fetches a CSRF token first (once per destination, then cached until SAP asks for a new one), with a GET on `WithCSRFFetchPath` (default `/sap/bc/adt/discovery`). If the fetch gets a non-2xx answer or no token, the call is never sent and the error classifies as `transport_error`, which reads like a network fault, and `Retryable` accepts it (a fetch that times out or is canceled keeps its own kind). This happens when:

- the fetch answers 2xx without an `X-CSRF-Token` header, i.e. the ICF node issues no token (to be expected when its CSRF protection is switched off; inferred, not measured);
- the fetch path does not exist on that node (the default exists only where ADT is served);
- the fetch is rejected with 401, for instance because it reached a SAP client the technical user does not exist in. Like any body-less 401 it is replayed once unless `WithRetry401(false)` is set, so a wrong password costs two failed logons per fetch. A failed fetch caches nothing, so that repeats on every mutating call.

Point `WithCSRFFetchPath` at the cheapest GET on the same ICF node as the mutating endpoints, and make sure the fetch reaches the right client. A `sap-client` written into the fetch path applies to every destination of the `Service`.

The full API surface is listed in the package documentation: [`btpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo), [`btpingo/ginpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo/ginpingo), [`btpingo/grpcpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo/grpcpingo), [`btpingo/humapingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo/humapingo).

## ginpingo

`BindStrictJSON(c, &dst, opts...)` decodes exactly one JSON value, allowing only whitespace after it. It returns `false` after calling `AbortError` on failure, so handlers should return immediately:

```go
var input struct {
	Name string `json:"name"`
}
if !ginpingo.BindStrictJSON(c, &input,
	ginpingo.WithMaxBytes(64<<10),
	ginpingo.WithDisallowUnknownFields(),
) {
	return
}
```

The default limit is `DefaultMaxBodyBytes` (1 MiB); `WithMaxBytes` sets a per-call limit without overriding a smaller `MaxBodySize` middleware limit. Overflow yields 413 `CodeRequestTooLarge`. Empty, malformed, type-mismatched, or trailing JSON yields 400 `CodeInvalidRequest`; `WithDisallowUnknownFields` also rejects unknown struct fields. Client messages are stable and generic; underlying errors are logged server-side via `AbortError`. Binding-tag validation is not performed.

## humapingo (huma)

`humapingo` makes a [huma](https://github.com/danielgtaylor/huma) API answer every error as the same envelope `ginpingo.AbortError` writes, as `application/json` with `request_id`, huma's own 422/400 validation errors included. Without it huma answers its own errors as `application/problem+json` without a request ID.

```go
humapingo.Install() // once, in main, before the first huma.Register

r := gin.New()
r.Use(ginpingo.RequestID())
api := humagin.New(r, huma.DefaultConfig("My API", "1.0.0"))
huma.Register(api, op, func(ctx context.Context, in *Input) (*Output, error) {
	return nil, humapingo.Error(ctx, http.StatusConflict, CodeInvoiceLocked, "invoice is locked")
})
```

- `Install` assigns huma's package-level `huma.NewError` and `huma.NewErrorWithContext`. That is process-global: call it once from `main` before any `huma.Register` (huma reads `NewError` at registration to publish the error schema) and never after the server starts. It runs at most once; options of later calls are ignored. `WithStatusCode(status, code)` maps a status huma raises itself to a code of your own.
- Return `humapingo.Error(ctx, status, code, msg)` from handlers. huma's own helpers (`huma.Error404NotFound`, …) have no context, so their envelope has an empty `request_id`.
- No error text reaches the client: only the structured fields of `huma.ErrorDetail` (location, message, the value the caller sent) are folded into `message`, e.g. `validation failed: query.limit: expected number >= 1 (got 0)`.
- `huma.DefaultConfig` adds a `$schema` key to every body, errors included; `cfg.CreateHooks = nil` removes it.
- The published OpenAPI document describes the error as the envelope under `application/json`, as the schemas `ErrorResponse` and `ErrorDetail`; an API with its own types of those names must rename them.
- Errors kept from the client are logged once at ERROR (`api error`, with `request_id`), like `AbortError`; for huma's context-free helpers the `request_id` is empty there too. A resolver may return `humapingo.Error`; its code and message are kept. A resolver's plain error is no longer shown to the client: return `*huma.ErrorDetail` for client-facing text.
- `humapingo` lives in the root module, so huma (v2.39.1 or newer) is in the module graph of every btpingo consumer; only services that import `humapingo` compile it.

Domain error codes: declare `const CodeInvoiceLocked btpingo.ErrorCode = "invoice_locked"` in your own package; lowercase snake_case, stable once released, never a built-in name. See the `btpingo` package documentation, "Domain error codes".

## grpcpingo (gRPC / Connect)

`grpcpingo` guards [connect-go](https://connectrpc.com/) handlers, which serve gRPC, gRPC-Web and Connect from one `http.Handler`. Its middleware have the plain `func(http.Handler) http.Handler` shape, so they wrap a handler directly or sit in a gin route through `gin.WrapH`. A rejected call is answered in the protocol of the request, and on a streaming call the status arrives on the stream. The package imports connect-go and `connectrpc.com/authn`; the root package and `ginpingo` do not.

```go
m := grpcpingo.Mapper{Domain: "myservice.example.com"} // ErrorInfo domain, required
path, h := testv1connect.NewTestServiceHandler(impl,
	connect.WithRecover(m.Recover),  // a panic becomes Internal with ErrorInfo
	connect.WithReadMaxBytes(1<<20), // limit for bodies without a Content-Length
)
guard := func(next http.Handler) http.Handler {
	return grpcpingo.Auth(validator, "myapp!t1.User", m)(grpcpingo.MaxBodySize(1<<20, m)(next))
}
r.POST(path+"*rpc", gin.WrapH(guard(h)))

srv := &http.Server{Handler: btpingo.CompressHandlerSkipping(r, path)}
```

- **`Auth(validator, scope, m)`** is `ginpingo.JWT` plus `RequireScope` for connect: `Authorization: Bearer` is required, the token is validated, `scope` must be in it. The context carries the forwarded token and the scopes as with `ginpingo.JWT`, and `WithContextFromClaims` adds more values from the claims. A missing or invalid token is `Unauthenticated` (reason `unauthorized`), a missing scope `PermissionDenied` (`forbidden`) with the message from `btpingo.MissingScopeMessage`, which names the required scope (`missing required scope myapp!t1.User`). Only an invalid token is logged, once at ERROR, as with `AbortError`. An empty scope panics at construction.
- **`MaxBodySize(limit, m)`** answers a `Content-Length` over `limit` with `ResourceExhausted` (`request_too_large`) and caps every body at `limit` bytes. Put `Auth` before it. A body without a `Content-Length` is caught by `connect.WithReadMaxBytes`, which gives the same code but no `ErrorInfo`, so set both. `Auth` and `MaxBodySize` panic at construction when `Mapper.Domain` is empty.
- **`Mapper`** maps a `btpingo.ErrorCode` to a gRPC code and exactly one `google.rpc.ErrorInfo` whose reason is the code and whose domain is `Mapper.Domain`. `DefaultCodes()` holds the mapping of the canonical codes; pass a changed copy as `Mapper.Codes` to add your own codes. An unknown code becomes `Internal`. `m.Recover` is the `connect.WithRecover` handler: it logs the panic and stack once and returns `Internal` with `ErrorInfo`.
- **`CompressHandlerSkipping(h, prefixes...)`** is `CompressHandler` except that paths under the prefixes go to `h` directly. A prefix should end with `/`, as connect-go's generated path does; an empty prefix panics. Use it for the RPC path: gzhttp would add an HTTP `Content-Encoding` to `application/grpc` responses, and gRPC clients reject that. gRPC and Connect compress messages on their own.

The example routes POST only. A service that enables Connect GET (`connect.WithIdempotency` plus `connect.WithHTTPGet`) must register GET for its path as well, and `MaxBodySize` does not limit the message a GET carries in its query string.

An access log in front of a gRPC service shows HTTP 200 for a failed call: the gRPC status travels in the trailers. Log the gRPC code if you want it in the access log.

## Response compression

```go
srv := &http.Server{Handler: btpingo.CompressHandler(router)}
```

`CompressHandler` wraps any `http.Handler` with response compression. A response is compressed with zstd or gzip only when the request's `Accept-Encoding` accepts one of them by q-value (zstd preferred on a tie); a request with no `Accept-Encoding`, one that excludes both, or a body under the minimum size is sent uncompressed. If a handler writes fewer or more bytes than its declared `Content-Length` (e.g. a proxied on-prem response cut off mid-copy), it aborts the connection instead of sending a cleanly compressed short or long body.

## Readiness (`/readyz`)

```go
ready := btpingo.NewReadiness(func(ctx context.Context) error {
    resp, err := svc.CallOnPremise(ctx, "MY_DESTINATION", http.MethodGet, "/sap/bc/my/node/ping", nil, nil)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode/100 != 2 {
        return fmt.Errorf("status %d", resp.StatusCode)
    }
    return nil
}, btpingo.WithReadinessGate(breaker.Gate)) // optional; any func() error, e.g. a LogonBreaker's Gate
mux.Handle("/readyz", ready)                 // net/http
r.GET("/readyz", gin.WrapH(ready))           // gin, outside the JWT group
r.HEAD("/readyz", gin.WrapH(ready))
```

`Readiness` answers "does the whole chain work?": Destination service, Connectivity proxy, Cloud Connector, the backend's service node and its technical user. The probe is yours (the cheapest real GET on your node); the handler owns everything else. Such an endpoint is unauthenticated and reachable from the internet, so it has these properties:

1. **Coarse body.** `200 {"status":"ok","upstream":"ok"}` or `503 {"status":"degraded","upstream":"unreachable"}`, nothing else: no system id, host, latency or error text. The error is logged at ERROR once per probe, so normally at most once per TTL.
2. **Cached verdict, both outcomes** (`WithReadinessTTL`, default 30 s). Caching only success would call an unreachable backend once per anonymous request.
3. **One probe at a time.** Concurrent requests share one in-flight probe, and no second probe starts while one runs; a waiter whose request ends returns at once while the probe continues and fills the cache. No request waits longer than the probe timeout plus one second.
4. **Detached, with its own deadline** (`WithReadinessProbeTimeout`, default 10 s). A caller that hangs up does not cache "not ready", and a hung backend does not hold goroutines for the API timeout.
5. **Panics are recovered** in the probe, logged with the stack and cached as "not ready". Unrecovered, a panic inside a shared probe would end the process.
6. **Gate** (`WithReadinessGate`). While the gate returns an error (e.g. a logon breaker is open), the answer is "not ready" without calling the backend, and the cached result is dropped. A probe already running then does not refill the cache, and until it ends later requests answer "not ready" without starting another (so a probe that ignores its context keeps it there). `Invalidate` does the same by hand.

GET and HEAD are answered, other methods get 405. `Ready(ctx)` gives the same verdict as a bool, e.g. for a gRPC health service.

Keep the platform health check (CF `health-check-type`) on a dependency-free `/healthz`: a health check that depends on SAP turns a Cloud Connector outage into app restarts. With a single instance, think twice before using `/readyz` as a CF readiness check: it removes the route during every backend outage.

## btpingotest (tests and local mocks)

`btpingotest` is for tests and local mock setups. Never import it from production code; CI fails if a library package does.

```go
caller, _ := btpingotest.NewHandlerCaller(fakeSAP, btpingotest.WithDestinationName("SAP"))
defer caller.Close()

xsuaa, _ := btpingotest.NewXSUAA(btpingotest.XSUAAConfig{
    XSAppName: "myapp!t1", AppClientID: "sb-myapp!t1",
    Clients: []btpingotest.XSUAAClient{{ClientID: "caller", Secret: "s", Scopes: []string{"openid", "myapp!t1.User"}}},
})
mux.Handle("/", xsuaa) // serves /token_keys and /oauth/token
validator, _ := btpingo.NewJWTValidator(ctx, xsuaa.Credentials(baseURL))
token, _ := xsuaa.MintToken("caller")
```

`HandlerCaller` is an `OnPremCaller` and `OnPremMutator` that serves any `http.Handler` behind a loopback HTTP server and calls it with an `http.Client` set up like the `Service`'s. It has the same destination check, header filtering, redirect policy, 401 retry, CSRF handshake, response size cap and context handling as the `Service`. Call `Close` when done.

The mock XSUAA issues RS256 tokens shaped like XSUAA's (`aud` is the caller's client ID plus the namespaces of the granted scopes), so the real `JWTValidator`, `ginpingo.JWT` and `RequireScope` run unchanged. The `scope` form parameter narrows the granted scopes; the application's own client asking for `scope=openid` gives a valid token that `RequireScope` answers with 403.

Known limitation, suspected for production too and not yet verified against a real XSUAA: `JWTValidator` requires the application's client ID in `aud`. A token of a foreign client that was granted the application's scope carries `aud` `[foreign-id, "<xsappname>"]` and is rejected with 401; only tokens of the application's own client pass.

## Safety defaults

- **Host pin:** an on-premise request always goes to the destination's own scheme and host. A path suffix, an authenticator or a redirect cannot steer it elsewhere. Redirects are followed only while they stay on that origin.
- **Response size cap:** on-premise response bodies are capped at 10 MiB by default (`WithOnPremResponseSizeLimit`).
- **Caching:** tokens and destination lookups are cached, and concurrent cache misses share a single upstream call.
- **Request IDs:** an inbound `X-Request-Id` is accepted only if it matches `^[A-Za-z0-9._-]{1,64}$`. Otherwise a fresh one is generated.

## Origin and stability

This code started as `internal/btp` in [go-sap-btp-cf-template](https://github.com/Hochfrequenz/go-sap-btp-cf-template). It is being extracted so that fixes reach every service as a dependency bump instead of being copied between forks.

Until `v1.0.0` the API may change between minor versions. A breaking change is always named in the release notes. The gin-specific helpers (`JWT`, `RequestID`, `RequireScope`, `MaxBodySize`, `AbortError`, `ProxyHandler`) have moved into the `ginpingo` subpackage, so that the core can be used without gin.

## License

MIT, see [LICENSE](LICENSE).
