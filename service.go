package btpingo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hochfrequenz/btpingo/internal/fwdheader"
	"github.com/hochfrequenz/btpingo/internal/limitbody"
	"github.com/hochfrequenz/btpingo/internal/onprem"
	"github.com/hochfrequenz/btpingo/internal/pathsuffix"
	"github.com/hochfrequenz/btpingo/internal/sapclient"
)

// OnPremCaller is the single-method contract Gin handlers should depend
// on for read-only on-premise calls. *Service satisfies it in production;
// unit tests substitute a fake with one method to exercise handler logic
// without standing up the XSUAA / Destination / Cloud Connector stack.
//
// Choose between OnPremCaller and OnPremMutator by the call's effect, not
// by its HTTP verb. A POST that only reads (e.g. because its input, such
// as a filter tree, does not fit in a URL) goes through CallOnPremise,
// which accepts any method and body and runs no CSRF handshake. Use
// OnPremMutator only for calls that change state on an endpoint that
// enforces CSRF.
//
// Signature mirrors Service.CallOnPremise exactly, so the interface is
// a no-op refactor for existing callers: swap the handler's parameter
// type from *Service to OnPremCaller and every call site keeps compiling.
type OnPremCaller interface {
	CallOnPremise(ctx context.Context, destName, method, pathSuffix string,
		headers http.Header, body io.Reader) (*http.Response, error)
}

// OnPremMutator is the mutating-call contract handlers should depend
// on for writes (POST / PUT / DELETE / PATCH against SAP endpoints
// that enforce CSRF). Implementations perform the X-CSRF-Token
// handshake transparently — callers just invoke
// CallOnPremiseMutating and get a response that already went through
// fetch-token → attach-token-and-cookies → retry-once-on-403.
//
// The handshake is not optional: a mutating call that finds no cached
// token for its destination (the first one, and any after a failed
// fetch or a CSRF 403) runs the CSRF token fetch first, and if the fetch
// fails the call fails without being sent (see
// Service.CallOnPremiseMutating). If the fetch path issues no token (as
// is to be expected, inferred and not measured, when it is served by an
// ICF node with CSRF protection switched off), every call through this
// interface fails. A read sent with POST belongs on
// OnPremCaller; see there.
//
// Handlers that mix reads and writes declare a composite interface
// at the usage site:
//
//	type InvoiceClient interface {
//	    btpingo.OnPremCaller
//	    btpingo.OnPremMutator
//	}
//
// *Service satisfies both so wiring stays unchanged.
type OnPremMutator interface {
	CallOnPremiseMutating(ctx context.Context, destName, method, pathSuffix string,
		headers http.Header, body io.Reader) (*http.Response, error)
}

// Service orchestrates a call to an on-premise SAP system behind the Cloud
// Connector: destination lookup → connectivity token → proxied call with the
// right auth headers. Safe for concurrent use.
//
// Service satisfies the OnPremCaller interface — handlers should accept
// that interface rather than *Service so unit tests can substitute a fake.
type Service struct {
	env                     *Env
	tokens                  *TokenFetcher
	destinations            *DestinationCache
	authenticators          *AuthenticatorRegistry
	mgmtClient              *http.Client
	onPremClient            *http.Client
	userAgent               string
	onPremResponseSizeLimit int64
	noRetry401              bool
	breaker                 *LogonBreaker

	// sapClients maps a destination name to the client WithSAPClient
	// configured for it; destinations not in the map get none.
	sapClients map[string]string

	// csrf runs the CSRF handshake of CallOnPremiseMutating.
	csrf *onprem.CSRF
}

// DefaultMgmtTimeout is the per-call timeout for management calls (XSUAA
// token exchange, Destination service lookup). Override with
// WithMgmtTimeout when a specific service needs a different value.
const DefaultMgmtTimeout = 10 * time.Second

// DefaultUserAgent is the User-Agent header sent on outbound on-prem
// requests when no WithUserAgent option is supplied. Services should
// set an explicit UA (e.g. name plus version from
// debug.ReadBuildInfo) so traces on the SAP side can tell callers of
// this library apart.
const DefaultUserAgent = "btpingo"

// DefaultCSRFFetchPath is the SAP path CallOnPremiseMutating calls
// with `X-CSRF-Token: Fetch` to retrieve a token. Defaults to ADT's
// bootstrap endpoint because ADT is the most common target for
// mutating on-prem calls. Override with WithCSRFFetchPath if
// the destination doesn't route /sap/bc/adt/* — a bare GET against
// a REST endpoint on the same ICF node works too, provided that node
// answers the fetch with a token (see CallOnPremiseMutating).
const DefaultCSRFFetchPath = "/sap/bc/adt/discovery"

// DefaultOnPremResponseSizeLimit caps how much of an on-prem response
// body Service will let a caller read. The Cloud Connector tunnel
// itself is trusted, but a misbehaving SAP backend, a misrouted
// hostname, or — for customer-managed CC topologies — a MITM between
// CC and SAP could otherwise stream gigabytes into the app's 128 MiB
// CF memory quota. 10 MiB is well above any legitimate typed-API
// response (ADT XML, a few hundred KiB of FI line items, etc.).
//
// On overshoot, the wrapped resp.Body returns ErrOnPremResponseTooLarge
// from Read; the caller's io.ReadAll surfaces it. The recommended
// translation is a 4xx (422) with a remedy, not a 502: see
// RecommendedStatus. [*Service.OnPremResponseSizeLimit] reports the
// effective cap.
//
// Override with WithOnPremResponseSizeLimit when a specific service
// has a route that legitimately returns more.
const DefaultOnPremResponseSizeLimit int64 = 10 << 20

// ErrOnPremResponseTooLarge is returned by reads on an on-prem response
// body once the per-call cap configured via WithOnPremResponseSizeLimit
// (default DefaultOnPremResponseSizeLimit) is exceeded. Callers using
// io.ReadAll surface this error from their ReadAll call. It classifies as
// OnPremFailureResponseTooLarge; the recommended translation in handlers
// is 422 with a message naming the remedy (ask for less), not 502, which
// would look like a Cloud Connector outage to the client. See
// RecommendedStatus.
var ErrOnPremResponseTooLarge = errors.New("on-prem response exceeds configured size limit")

// ErrCSRFFetchFailed is wrapped by the error of CallOnPremiseMutating when
// its CSRF token fetch was answered but yielded no token: a non-2xx status
// (the fetch path does not exist, or the fetch was rejected with 401), or
// a 2xx without an X-CSRF-Token header (a node that issues no token). The
// mutating request was not executed: it was either not sent at all, or
// sent once with a cached token, refused by SAP's CSRF check (403 with
// X-CSRF-Token: Required), and the re-fetch then failed. The error
// message carries the fetch path and status for the log. It classifies
// as OnPremFailureCSRFFetchFailed; Retryable retries it only if the fetch
// was answered 502 or 503. A fetch that failed without an answer is not
// wrapped: a timeout stays a timeout.
var ErrCSRFFetchFailed = errors.New("csrf token fetch failed")

// ErrOnPremCrossOriginRedirect is returned by CallOnPremise and
// CallOnPremiseMutating when the on-prem system answers with a redirect
// to a different scheme or host than the request it redirects. Such a
// redirect is not followed: CallOnPremise pins the first request to the
// destination's scheme+host, and following a Location elsewhere would
// send the next request — through the Connectivity proxy, with a fresh
// Proxy-Authorization, and for the same hostname on another port or
// scheme also with the destination's Authorization — to a target nobody
// configured. Same-origin
// redirects are still followed. Like any transport error it classifies
// as OnPremFailureTransport.
var ErrOnPremCrossOriginRedirect = errors.New("on-prem redirect to a different scheme or host")

// checkOnPremRedirect is the on-prem client's CheckRedirect, shared with
// btpingotest.HandlerCaller; see onprem.RedirectPolicy.
var checkOnPremRedirect = onprem.RedirectPolicy(ErrOnPremCrossOriginRedirect)

// ServiceOption configures NewService. Use WithUserAgent, WithMgmtTimeout,
// and WithOnPremiseTimeout to tune the defaults; zero options keeps the
// built-in values.
type ServiceOption func(*serviceOptions)

type serviceOptions struct {
	userAgent               string
	mgmtTimeout             time.Duration
	onPremiseTimeout        time.Duration
	csrfFetchPath           string
	onPremResponseSizeLimit int64
	destinationCacheTTL     time.Duration
	noRetry401              bool
	breaker                 *LogonBreaker
	sapClients              map[string]string
	sapClientErrs           []error
}

// WithUserAgent sets the User-Agent header for outbound on-prem requests.
// An empty string resets to DefaultUserAgent.
func WithUserAgent(ua string) ServiceOption {
	return func(o *serviceOptions) { o.userAgent = ua }
}

// WithMgmtTimeout overrides the management-call timeout (XSUAA, Destination
// service lookup). Zero resets to DefaultMgmtTimeout.
func WithMgmtTimeout(d time.Duration) ServiceOption {
	return func(o *serviceOptions) { o.mgmtTimeout = d }
}

// WithOnPremiseTimeout overrides the per-call timeout for on-prem requests.
// Zero resets to DefaultOnPremiseTimeout.
func WithOnPremiseTimeout(d time.Duration) ServiceOption {
	return func(o *serviceOptions) { o.onPremiseTimeout = d }
}

// WithCSRFFetchPath overrides the SAP path CallOnPremiseMutating calls
// to pick up a fresh X-CSRF-Token. Empty string resets to
// DefaultCSRFFetchPath. Change this if your destination doesn't host
// /sap/bc/adt/* — pass the path of any GET-capable SAP endpoint that
// responds to `X-CSRF-Token: Fetch` with a token and a session cookie.
// The path is shared by all destinations; with WithSAPClient, leave
// sap-client out of it (NewService fails otherwise), the option adds
// each destination's own client to the fetch.
func WithCSRFFetchPath(path string) ServiceOption {
	return func(o *serviceOptions) { o.csrfFetchPath = path }
}

// WithOnPremResponseSizeLimit caps the per-call on-prem response body.
// Reads that would push a single response past `bytes` return
// ErrOnPremResponseTooLarge from the wrapped resp.Body. Zero or
// negative resets to DefaultOnPremResponseSizeLimit — a negative limit
// has no sensible meaning as a cap, and limitbody's slice math
// assumes a non-negative one. Pass a larger value if a single route
// legitimately returns more.
func WithOnPremResponseSizeLimit(bytes int64) ServiceOption {
	return func(o *serviceOptions) { o.onPremResponseSizeLimit = bytes }
}

// WithDestinationCacheTTL overrides how long a looked-up destination is
// reused before CallOnPremise asks the Destination service again.
// Zero or negative resets to DefaultDestinationCacheTTL.
func WithDestinationCacheTTL(d time.Duration) ServiceOption {
	return func(o *serviceOptions) { o.destinationCacheTTL = d }
}

// WithRetry401 controls the one replay of a body-less call after a 401.
// The default is true: CallOnPremise drops the cached connectivity token
// and destination and repeats the call once. Pass false to return the
// first 401 as-is (the caches are still dropped, so the next call looks
// both up fresh). Use false when a replay is costly, e.g. a wrong
// destination password would otherwise cost two failed logons per call
// and risk locking the SAP user. Body-carrying calls are never replayed.
func WithRetry401(retry bool) ServiceOption {
	return func(o *serviceOptions) { o.noRetry401 = !retry }
}

// WithLogonBreaker routes every on-premise attempt of the Service through
// b: CallOnPremise, and with it the CSRF token fetch and the call of
// CallOnPremiseMutating. A refused call fails with ErrLogonRejected (or
// ErrLogonUnverified) without reaching the on-prem system. It implies
// WithRetry401(false): a replay after a 401 would cost a second failed
// logon. The destination token and the destination lookup run before
// the breaker, so their failures do not count as attempts. See
// LogonBreaker for the states and the bounds on failed logons. A nil b
// installs no breaker.
func WithLogonBreaker(b *LogonBreaker) ServiceOption {
	return func(o *serviceOptions) { o.breaker = b }
}

// ErrSAPClientConflict is returned by CallOnPremise and
// CallOnPremiseMutating, before anything is sent, when WithSAPClient
// configured a client for the destination and the caller supplied
// sap-client as well, in the path's query or as a header. The
// configured client is never silently overridden, and sap-client is
// never sent twice. Remove it from the call; the option adds it.
// ClassifyOnPremError reports it as OnPremFailureSAPClientConflict.
var ErrSAPClientConflict = errors.New("sap-client supplied by the caller and configured with WithSAPClient")

// WithSAPClient sends sap-client=<client> as a query parameter on every
// on-prem request this Service sends to destName: CallOnPremise,
// CallOnPremiseMutating, the CSRF token fetch of the latter, and the
// replay after a 401. client must be exactly three digits; it is kept
// as text, so "010" keeps its leading zero. Repeatable, one call per
// destination, because one Service can serve several destinations
// whose clients differ. Configuring a different client for a
// destination that already has one makes NewService fail. destName
// must match the name passed to CallOnPremise exactly; a call to any
// other name gets no client and no error.
//
// An ICF node logs the user on in the client named by sap-client.
// Without it, the client fixed in the ICF service's logon data decides
// if there is one, otherwise the system's login/system_client profile
// parameter, which differs from system to system. A wrong client
// answers 401 when the user does not exist there (indistinguishable
// from a wrong password), or 200 with real data from the wrong client
// when it does. Destinations usually carry no client, and the
// Destination service's sap-client property is not read by this
// library: set it here, or the system default decides. Have the
// backend report the client it ran in (e.g. sy-mandt in a status
// endpoint) so a consumer can verify it.
//
// Precedence: the configured client is the only one sent. A call to
// destName whose path query or headers already carry sap-client (any
// case) fails with ErrSAPClientConflict before anything is sent, and so
// does NewService when the CSRF fetch path (WithCSRFFetchPath) carries
// one, since that path is shared by all destinations. Destinations
// without this option are unchanged: whatever the caller puts in the
// path is sent as-is.
func WithSAPClient(destName, client string) ServiceOption {
	return func(o *serviceOptions) {
		switch {
		case destName == "":
			o.sapClientErrs = append(o.sapClientErrs, errors.New("WithSAPClient: empty destination name"))
			return
		case !sapclient.Valid(client):
			o.sapClientErrs = append(o.sapClientErrs, fmt.Errorf("WithSAPClient(%q): client %q is not exactly three digits", destName, client))
			return
		}
		if prev, ok := o.sapClients[destName]; ok && prev != client {
			o.sapClientErrs = append(o.sapClientErrs, fmt.Errorf("WithSAPClient(%q): client %q conflicts with %q set before", destName, client, prev))
			return
		}
		if o.sapClients == nil {
			o.sapClients = map[string]string{}
		}
		o.sapClients[destName] = client
	}
}

// NewService wires a Service using the defaults listed in DefaultMgmtTimeout,
// DefaultOnPremiseTimeout, and DefaultUserAgent, plus DefaultAuthenticators()
// and a TokenFetcher with its own http.Client. Pass ServiceOptions to tune
// timeouts or the outbound User-Agent.
func NewService(env *Env, opts ...ServiceOption) (*Service, error) {
	if env == nil {
		return nil, errors.New("nil env")
	}
	if env.Dest == nil {
		return nil, ErrNoDestinationBinding
	}
	if env.Conn == nil {
		return nil, ErrNoConnectivityBinding
	}

	o := serviceOptions{
		userAgent:               DefaultUserAgent,
		mgmtTimeout:             DefaultMgmtTimeout,
		onPremiseTimeout:        DefaultOnPremiseTimeout,
		csrfFetchPath:           DefaultCSRFFetchPath,
		onPremResponseSizeLimit: DefaultOnPremResponseSizeLimit,
	}
	for _, opt := range opts {
		opt(&o)
	}
	// Treat zero/empty field values as "use the default" so callers can
	// compose a struct of options without knowing which fields they care
	// about — e.g. WithMgmtTimeout(0) falls back to the constant.
	if o.userAgent == "" {
		o.userAgent = DefaultUserAgent
	}
	if o.mgmtTimeout == 0 {
		o.mgmtTimeout = DefaultMgmtTimeout
	}
	if o.onPremiseTimeout == 0 {
		o.onPremiseTimeout = DefaultOnPremiseTimeout
	}
	if o.csrfFetchPath == "" {
		o.csrfFetchPath = DefaultCSRFFetchPath
	}
	if o.onPremResponseSizeLimit <= 0 {
		o.onPremResponseSizeLimit = DefaultOnPremResponseSizeLimit
	}
	if err := errors.Join(o.sapClientErrs...); err != nil {
		return nil, err
	}
	if len(o.sapClients) > 0 && sapclient.InPath(o.csrfFetchPath) {
		return nil, fmt.Errorf("%w: CSRF fetch path %q carries sap-client; drop it, WithSAPClient adds the client per destination",
			ErrSAPClientConflict, o.csrfFetchPath)
	}

	tokens := NewTokenFetcher(nil)

	transport, err := NewOnPremiseTransport(env.Conn, func(req *http.Request) (string, error) {
		return tokens.Fetch(req.Context(), env.Conn.URL, env.Conn.ClientID, env.Conn.ClientSecret)
	})
	if err != nil {
		return nil, fmt.Errorf("on-premise transport: %w", err)
	}

	// The management client (XSUAA, Destination service) and the on-prem
	// client must be distinct: the on-prem one has a RoundTripper that
	// routes through the Connectivity proxy. Re-using it for management
	// calls would tunnel XSUAA token requests through the reverse proxy.
	mgmtClient := &http.Client{Timeout: o.mgmtTimeout}

	return &Service{
		env:                     env,
		tokens:                  tokens,
		destinations:            NewDestinationCache(mgmtClient, o.destinationCacheTTL),
		authenticators:          DefaultAuthenticators(),
		mgmtClient:              mgmtClient,
		onPremClient:            &http.Client{Transport: transport, Timeout: o.onPremiseTimeout, CheckRedirect: checkOnPremRedirect},
		userAgent:               o.userAgent,
		onPremResponseSizeLimit: o.onPremResponseSizeLimit,
		noRetry401:              o.noRetry401 || o.breaker != nil,
		breaker:                 o.breaker,
		sapClients:              o.sapClients,
		csrf:                    onprem.NewCSRF(o.csrfFetchPath, ErrCSRFFetchFailed),
	}, nil
}

// LogonBreaker returns the breaker installed with WithLogonBreaker, or
// nil. A nil *LogonBreaker is a valid LogonGate that never pauses, so a
// readiness check can call it unconditionally.
func (s *Service) LogonBreaker() *LogonBreaker { return s.breaker }

// Authenticators exposes the registry so callers can plug in Auth0 / SSO /
// PrincipalPropagation handlers at startup.
func (s *Service) Authenticators() *AuthenticatorRegistry { return s.authenticators }

// OnPremResponseSizeLimit returns the effective per-call cap on an on-prem
// response body, in bytes: the value set with WithOnPremResponseSizeLimit,
// or DefaultOnPremResponseSizeLimit when the option was not given or was
// zero or negative. It is fixed at NewService.
//
// Use it to name the limit in a response-too-large message, and to size a
// service's own backstop cap (for an OnPremCaller that is not a *Service,
// e.g. a test double) from the configured value rather than from
// DefaultOnPremResponseSizeLimit. A backstop pinned to the default would
// silently become the lower limit the day the option raises it. Handlers
// that depend on OnPremCaller can reach it without depending on *Service
// through a one-method interface of their own (btpingotest.HandlerCaller
// implements it too; a decorator around *Service must forward it, or the
// assertion below falls back to the default):
//
//	type sizeLimiter interface{ OnPremResponseSizeLimit() int64 }
//
//	limit := btpingo.DefaultOnPremResponseSizeLimit
//	if l, ok := caller.(sizeLimiter); ok {
//		limit = l.OnPremResponseSizeLimit()
//	}
func (s *Service) OnPremResponseSizeLimit() int64 { return s.onPremResponseSizeLimit }

// CallOnPremise runs the three-leg sequence for destination `destName` and
// forwards `method path` (path is appended to the destination's URL). The
// destination token fetch and the destination lookup itself are both
// cached (DefaultDestinationCacheTTL for the latter), so a call does
// not pay a full Destination-service round trip every time. On EVERY
// 401 the connectivity token is invalidated and the cached destination
// is dropped — bearer tokens can expire between cache check and
// on-prem receipt, and a destination's own credentials (e.g. a
// BasicAuthentication password) can be rotated in the cockpit, so
// neither stale value should keep being served. The call itself is
// retried only when body is nil: a body-carrying call's io.Reader is
// already consumed by the failed attempt and cannot be safely
// re-sent, so it returns the 401 as-is: but because the caches were
// already dropped, the next call on this destination looks both up
// fresh and heals itself. 403 is NOT retried and does NOT invalidate
// either cache: it means "authenticated but not authorized", which a
// fresh token cannot fix and re-trying would mask real
// auth-policy bugs.
// WithRetry401(false) switches that single replay off, and so does
// WithLogonBreaker, which also guards the call itself. Use Origin401 on
// a 401 response to tell the connectivity proxy's rejection from the
// on-prem system's.
// The returned response body must be closed by the caller.
//
// The returned resp.Body is capped at DefaultOnPremResponseSizeLimit
// (override via WithOnPremResponseSizeLimit). A read past the cap
// returns ErrOnPremResponseTooLarge; an io.ReadAll caller sees that
// error from the call. Surface it as a 4xx (RecommendedStatus suggests
// 422) with a remedy, not as 502: the request was valid, only its answer
// is too large. The cap protects against an SAP/CC misroute streaming
// gigabytes into the CF memory quota; OnPremResponseSizeLimit reports
// its effective value.
func (s *Service) CallOnPremise(ctx context.Context, destName, method, pathSuffix string, headers http.Header, body io.Reader) (*http.Response, error) {
	if err := pathsuffix.Check(pathSuffix); err != nil {
		return nil, err
	}
	// The destination's sap-client is handled here, the one place every
	// on-prem request passes: the CSRF fetch and the mutating call of
	// CallOnPremiseMutating come through CallOnPremise, and the 401
	// replay below goes through callOnce with the same client.
	client, ok := s.sapClients[destName]
	if ok {
		if err := sapclient.Check(pathSuffix, headers, ErrSAPClientConflict); err != nil {
			return nil, err
		}
	}

	destToken, err := s.tokens.Fetch(ctx, s.env.Dest.URL, s.env.Dest.ClientID, s.env.Dest.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("destination token: %w", err)
	}
	dest, err := s.destinations.Lookup(ctx, s.env.Dest, destToken, destName)
	if err != nil {
		return nil, fmt.Errorf("destination lookup: %w", err)
	}

	// The sap-client check above and the destination lookup run before
	// the breaker: a caller bug or a lookup failure never counts as a
	// logon attempt nor takes the verifier or probe slot.
	resp, err := s.breaker.guard(ctx, destName, s.onPremClient.Timeout, func(ctx context.Context) (*http.Response, error) {
		return s.callOnce(ctx, dest, method, pathSuffix, client, headers, body)
	})
	if err != nil {
		return nil, err
	}
	// A 401 means the connectivity token, the destination's own
	// credentials, or both are stale — e.g. a BasicAuthentication
	// password rotated in the cockpit — and the cached entries would
	// otherwise keep serving the stale values for up to their
	// respective TTLs. Drop both on every 401, regardless of whether
	// this call can retry, so at least the NEXT call on this
	// destination starts from a clean cache.
	if resp.StatusCode == http.StatusUnauthorized {
		s.invalidateOn401(destName)
	}
	// Body may be read-once (io.Reader), so we only retry when the caller
	// handed us nil — safer than silently draining and re-seeking. A
	// body-carrying call that gets a 401 returns it as-is; the cache
	// invalidation above still lets the next call heal itself.
	if !s.noRetry401 && onprem.Retry401(resp.StatusCode, body) {
		_ = resp.Body.Close()
		dest, err = s.destinations.Lookup(ctx, s.env.Dest, destToken, destName)
		if err != nil {
			return nil, fmt.Errorf("destination lookup: %w", err)
		}
		resp, err = s.callOnce(ctx, dest, method, pathSuffix, client, headers, nil)
		// The retry's lookup refilled both caches. If the retry is
		// rejected too, those values are known bad: drop them again so
		// they are not served to the next call. No further retry.
		if err == nil && resp.StatusCode == http.StatusUnauthorized {
			s.invalidateOn401(destName)
		}
	}
	return resp, err
}

// invalidateOn401 drops the cached Connectivity token and the cached
// destination after an on-prem 401, so the next attempt fetches both
// fresh.
func (s *Service) invalidateOn401(destName string) {
	s.tokens.Invalidate(s.env.Conn.URL, s.env.Conn.ClientID)
	s.destinations.Invalidate(s.env.Dest, destName)
}

// CallOnPremiseMutating is the write counterpart of CallOnPremise.
// SAP ICF endpoints that accept POST / PUT / DELETE / PATCH typically
// require a CSRF token in `X-CSRF-Token`, together with the SAP
// session cookies set by the server when the token was first minted.
// This method runs that handshake for you:
//
//  1. Look up the token + cookies for `destName` in the Service's
//     CSRF cache; on a miss, GET the configured CSRF fetch path
//     (WithCSRFFetchPath, default DefaultCSRFFetchPath) with
//     `X-CSRF-Token: Fetch` and cache what comes back.
//  2. Attach the cached token and cookies to the mutating call and
//     send it.
//  3. On a 403 carrying `X-CSRF-Token: Required` (SAP's signal that
//     the server-side session was recycled), invalidate the cache,
//     re-fetch once, and retry the mutating call a single time.
//
// The request body is buffered up-front so the retry can re-read it.
// If your body is too large to buffer, write your own handshake on
// top of CallOnPremise rather than using this helper.
//
// Returns the final response (body must be closed by the caller) or
// the underlying error. A 403 that is NOT a CSRF-required signal
// (i.e. a real authorization failure) surfaces to the caller as-is,
// no retry.
//
// The token fetch in step 1 is unconditional: nothing checks whether
// the endpoint enforces CSRF at all. A cached token is reused until a
// 403 with `X-CSRF-Token: Required` drops it. The fetch fails, and
// the mutating call is never sent, when
//
//   - the fetch answers with a non-2xx status: the fetch path does not
//     exist on the system behind this destination (the default
//     DefaultCSRFFetchPath exists only where ADT is served), or the
//     fetch is rejected with 401, for instance because it reached a
//     client the technical user does not exist in;
//   - the fetch answers 2xx without an `X-CSRF-Token` header, which is
//     what to expect from a node that does not enforce CSRF (inferred,
//     not measured against a live system).
//
// Either failure wraps ErrCSRFFetchFailed: ClassifyOnPremError reports it
// as OnPremFailureCSRFFetchFailed, RecommendedStatus as 502, and
// Retryable retries it only if the fetch was answered 502 or 503. The
// same holds for the re-fetch after a 403 with X-CSRF-Token: Required.
// A fetch that fails without an answer (a transport error, a timeout, a
// call a LogonBreaker refused) keeps that error's own kind. Use
// CallOnPremise for calls that do not change state, whatever their verb.
//
// The fetch is a body-less GET through CallOnPremise, so a 401 on it is
// replayed once unless WithRetry401(false) is set: two failed logons
// per fetch against a Basic-auth destination with a wrong password.
// A failed fetch caches nothing, so every later mutating call fetches
// again and pays the same again.
// Point WithCSRFFetchPath at the cheapest GET on the same ICF node as
// the mutating endpoints. The fetch logs the user on like any call, so
// it must reach the right SAP client: a sap-client in the fetch path is
// Service-wide, which is only right while all destinations share one
// client.
//
// As with CallOnPremise, resp.Body is capped at
// DefaultOnPremResponseSizeLimit (override via WithOnPremResponseSizeLimit);
// a read past the cap returns ErrOnPremResponseTooLarge.
func (s *Service) CallOnPremiseMutating(ctx context.Context, destName, method, pathSuffix string, headers http.Header, body io.Reader) (*http.Response, error) {
	// Refuse a caller-supplied sap-client before the CSRF fetch, so a
	// call that fails anyway does not cost a logon first.
	if _, ok := s.sapClients[destName]; ok {
		if err := sapclient.Check(pathSuffix, headers, ErrSAPClientConflict); err != nil {
			return nil, err
		}
	}
	return s.csrf.Do(ctx, s.CallOnPremise, destName, method, pathSuffix, headers, body)
}

// callOnce sends one request. sapClient, when not empty, is appended as
// sap-client to the query of the joined URL, so an empty pathSuffix
// still asks for the destination URL itself.
func (s *Service) callOnce(ctx context.Context, dest *Destination, method, pathSuffix, sapClient string, headers http.Header, body io.Reader) (*http.Response, error) {
	// Parse the destination base URL up front so we can pin the request's
	// scheme+host below. dest.URL comes from the SAP Destination service
	// (operator-configured, trusted); pathSuffix is user-influenced and
	// only sanitised for traversal/encoding in CallOnPremise. Pinning the
	// host here closes the remaining server-side-request-forgery gap: even
	// if a future caller forwards a crafted suffix, the request can never
	// be steered to a different scheme or host than the configured
	// destination.
	base, err := url.Parse(trimSlash(dest.URL))
	if err != nil {
		return nil, fmt.Errorf("parse destination url %q: %w", dest.URL, err)
	}
	target := base.String()
	if pathSuffix != "" {
		if !strings.HasPrefix(pathSuffix, "/") {
			pathSuffix = "/" + pathSuffix
		}
		target += pathSuffix
	}
	if sapClient != "" {
		target = sapclient.Append(target, sapClient)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("build on-prem request: %w", err)
	}
	// SSRF guard: the user-influenced pathSuffix must not be able to
	// redirect the call away from the destination's own scheme+host.
	if req.URL.Scheme != base.Scheme || req.URL.Host != base.Host {
		return nil, fmt.Errorf("on-prem request target %q does not match destination host %s://%s", target, base.Scheme, base.Host)
	}
	fwdheader.Forward(req.Header, headers)
	// A neutral, self-identifying UA. Impersonating a browser to get past
	// a system-specific SAP filter is not a BTP requirement and is not
	// done here. The concrete value comes from WithUserAgent (or
	// DefaultUserAgent) — services should pass WithUserAgent so
	// SAP-side traces distinguish the caller.
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", s.userAgent)
	}
	// Multi-CC routing header: only set when the destination carries a
	// LocationId. Setting it otherwise can make the Connectivity service
	// reject the call with "unknown location".
	if dest.CloudConnectorLocationID != "" {
		req.Header.Set("SAP-Connectivity-SCC-Location_ID", dest.CloudConnectorLocationID)
	}

	if err := s.authenticators.Apply(ctx, req, dest); err != nil {
		return nil, fmt.Errorf("apply destination auth: %w", err)
	}
	// Re-check the pin: an authenticator receives the mutable request
	// (DestinationAuthenticator is a public extension point), so a custom
	// one could otherwise steer it to another scheme or host.
	if req.URL.Scheme != base.Scheme || req.URL.Host != base.Host {
		return nil, fmt.Errorf("destination authenticator changed the on-prem request target to %s://%s; destination host is %s://%s",
			req.URL.Scheme, req.URL.Host, base.Scheme, base.Host)
	}
	resp, err := s.onPremClient.Do(req)
	if err != nil {
		return nil, err
	}
	// Cap the readable body so a misbehaving SAP / misrouted endpoint /
	// MITM in a customer-managed CC topology cannot stream gigabytes
	// into the app's 128 MiB CF memory quota. The wrap is transparent
	// to honest callers — io.ReadAll on a small response works as
	// before; an attempt to read past the cap returns
	// ErrOnPremResponseTooLarge from Read, which the caller's io.ReadAll
	// surfaces as a typed error.
	resp.Body = limitbody.New(resp.Body, s.onPremResponseSizeLimit, ErrOnPremResponseTooLarge)
	return resp, nil
}

// filterForwardedCookies keeps only the SAP session cookies of one
// inbound Cookie header value; see fwdheader.FilterCookies.
func filterForwardedCookies(cookieHeader string) string {
	return fwdheader.FilterCookies(cookieHeader)
}
