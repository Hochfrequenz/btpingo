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
svc, err := btpingo.NewService(env, btpingo.WithUserAgent("my-service/1.0"))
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
		http.MethodGet, "/sap/bc/ping?sap-client=100", nil, nil)
	if err != nil {
		ginpingo.AbortError(c, http.StatusBadGateway, btpingo.CodeUpstreamUnreachable,
			"on-premise system unreachable", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	c.Status(resp.StatusCode)
})
```

### 401 handling

On a 401, `CallOnPremise` drops the cached connectivity token and destination. A body-less call is then replayed once with fresh values; a call with a body is not replayed (the next call heals itself). The replay costs a second logon at the SAP system when the destination password is wrong. `btpingo.WithRetry401(false)` returns the first 401 as-is (caches are still dropped); `btpingotest.WithRetry401(false)` does the same for `HandlerCaller`.

`btpingo.Origin401(resp)` tells where a 401 came from, from the headers alone: `Origin401OnPrem` if the response has a `WWW-Authenticate` challenge (the ICF node rejected the credentials), `Origin401Proxy` if it has none (most likely the connectivity proxy rejected btpingo's bearer token, which self-heals), `Origin401None` for any other status. This is a heuristic: it relies on RFC 9110 requiring a challenge on an origin server's 401, and an on-prem system that omits it is reported as `Origin401Proxy`. The proxy's actual answer has not been verified against a live system and must be checked before relying on it; 407 and 403 are not classified. Call `Origin401` on the response before reading or dropping it. Act on a rejected logon (e.g. open a circuit breaker) only on `Origin401OnPrem`.

### Logon breaker (Basic-auth destinations)

With a `BasicAuthentication` destination, ICF checks the technical user's password on every request, and SAP locks the user after `login/fails_to_user_lock` failed logons. The value is set per system (RZ11, and the user's security policy if one is assigned); SAP's documented default is **5** (permissible 1-99), and the counter is reset only by a successful logon, not by time. So after a wrong or rotated password, every call and every readiness probe brings the user closer to the lock.

`btpingo.NewLogonBreaker()` stops calling. Install it with `btpingo.WithLogonBreaker(b)`: every on-prem attempt of the Service then goes through it, including the CSRF token fetch and the call of `CallOnPremiseMutating`, and the 401 replay is switched off (it would cost a second failed logon). `b.Wrap(caller)` decorates any other `OnPremCaller` (`CallOnPremise` only; switch off its own replay). `btpingotest.WithLogonBreaker(b)` does the same for `HandlerCaller`.

States per destination: **unverified** (start; one call at a time until the first verdict, so a burst cannot lock the user before the breaker reacts), **closed**, **open** (after a rejected logon; calls fail fast with `ErrLogonRejected`, one probe per interval, default 15 min; an accepted probe closes it) and **latched** (after `WithLatchAfter` consecutive rejected probes, default **1**: no probe until restart). Three 401s without a challenge in a row also open it, and one on the probe of an open breaker counts as a rejected probe, in case something strips the challenge. A probe or verifier that learns nothing is not a verdict; the next probe follows after `min(interval, 1m)`. The probe is not cancelled by a client that hangs up.

How an answer is read is a `Verdict`: by default a 2xx is accepted, a 401 is rejected (`Origin401` proxy: counted only as above), everything else, 403 included, teaches nothing. btpingo cannot tell an application's own 403 from a deactivated node's, so `WithVerdict` lets a product accept any answer carrying its backend's own error body and return `VerdictPaused` for a 403 without one; a pause stops calls like a rejection but never counts towards the latch. `PeekBody` reads an error body without consuming it. A 403 with `X-CSRF-Token: Required` (SAP's routine session-recycled signal) never reaches the hook and never pauses.

Measured on SAP_BASIS 750 and 816 (raw HTTP Basic calls to an ICF node, no Cloud Connector):

| Cause | Answer |
|---|---|
| Wrong password, locked user, unknown client (on 816 also an initial password) | 401, `WWW-Authenticate: Basic realm=...` |
| Missing or wrong `S_ICF` authorization, on a node with an authorization value | 500 with an HTML page, not 403 |
| Inactive ICF node (measured separately, on 750) | 403 without body |
| Valid user without any roles | 200 |

What the connectivity proxy sends when it rejects btpingo's own bearer has not been measured.

**Bounds on failed logons per process start and per app instance** (every instance and every restart has its own budget), with latch L: from startup **1 + L**, or **3 + L** if the challenge is stripped; after a successful logon **N + L** (N = calls in flight when the password went bad), or **3N + L** with stripped challenges, which depend on concurrency and cannot be guaranteed. With the default L = 1 and SAP's default of 5: 2 from startup, 4 with stripped challenges, and N <= 3 mid-traffic stay below it, but a second restart with the same wrong password locks the user. L = 2 reaches 5 on the stripped-challenge path; L >= 3 locks the user from startup. Keep 1 + L (and 3 + L) below the system's value, and fix the destination before restarting. The bounds count answered attempts: a logon that failed at SAP but whose answer was lost (timeout, reset) is not seen as a rejection.

Handlers map `ErrLogonRejected` (`ClassifyOnPremError` kind `logon_rejected`) to **503** with code `sap_logon_rejected` (`CodeSAPLogonRejected`): the remedy is an operator fixing the destination, unlocking the user and, if latched, restarting the app. `ginpingo.ProxyHandler` does this. `Retry` does not repeat a refused call. A readiness check gates on `b.Gate` (a `func() error`: non-nil while any destination is paused) or `b.Paused(dest)` for one destination (the `LogonGate` interface; `svc.LogonBreaker()` returns the installed breaker, and a nil one never pauses) before its cache and its own probe, and drops a cached "ready" while it is non-nil; once a probe is due it is nil, so the readiness call can be the probe.

Handlers should depend on the `OnPremCaller` (reads) or `OnPremMutator` (writes with CSRF) interface, not on `*Service`. Then a test can pass a one-method fake.

The full API surface is listed in the package documentation: [`btpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo), [`btpingo/ginpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo/ginpingo), [`btpingo/grpcpingo`](https://pkg.go.dev/github.com/hochfrequenz/btpingo/grpcpingo).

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
