package humapingo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/hochfrequenz/btpingo"
)

// ErrorResponse is the huma error type that marshals to exactly
// [btpingo.ErrorEnvelope]: {"error":{"code","message","request_id"}}.
//
// It embeds the envelope instead of redeclaring its fields, so the huma
// and gin surfaces share one definition. encoding/json and huma's schema
// generator both flatten the anonymous embedded struct, so the body and
// the published OpenAPI schema agree.
//
// The Error method (the error interface) hides the embedded envelope's
// Error field: read the fields as e.ErrorEnvelope.Error.Code.
//
// It implements huma.StatusError and huma.HeadersError. It deliberately
// does not implement huma.ContentTypeFilter: that is how huma's own
// ErrorModel becomes application/problem+json, on the wire and in the
// OpenAPI document. Without it the envelope is plain application/json.
type ErrorResponse struct {
	btpingo.ErrorEnvelope

	// status reaches huma through GetStatus and never the body: the
	// envelope does not repeat the HTTP status line.
	status int
	// headers are extra response headers (for example Retry-After on a
	// 429). Unexported, so never in the body.
	headers http.Header
}

// Error returns the client-facing message, which is user-safe by
// construction.
func (e *ErrorResponse) Error() string { return e.ErrorEnvelope.Error.Message }

// GetStatus implements huma.StatusError.
func (e *ErrorResponse) GetStatus() int { return e.status }

// GetHeaders implements huma.HeadersError: huma adds these headers to the
// response before writing a handler-returned error. Never nil, because
// huma.ErrorWithHeaders adds to the returned map.
func (e *ErrorResponse) GetHeaders() http.Header {
	if e.headers == nil {
		e.headers = http.Header{}
	}
	return e.headers
}

// WithHeader returns e with the response header key set to value, for
// example Retry-After on a 429. It modifies and returns e itself.
func (e *ErrorResponse) WithHeader(key, value string) *ErrorResponse {
	e.GetHeaders().Set(key, value)
	return e
}

// NewError returns the envelope with the given status, code, user-safe
// message and request ID. Prefer [Error] in a handler, which reads the
// request ID from the context.
//
// msg is what the client sees. Never pass err.Error() here.
func NewError(status int, code btpingo.ErrorCode, msg, requestID string) *ErrorResponse {
	return &ErrorResponse{
		ErrorEnvelope: btpingo.ErrorEnvelope{
			Error: btpingo.ErrorDetail{Code: code, Message: msg, RequestID: requestID},
		},
		status: status,
	}
}

// Error is the one-call way for a huma handler to answer with the
// envelope:
//
//	return nil, humapingo.Error(ctx, http.StatusNotFound, btpingo.CodeNotFound, "invoice not found")
//
// request_id is [btpingo.RequestIDFromContext] of ctx, which must be the
// handler's ctx (the request context). huma writes a handler-returned
// huma.StatusError as is, without going through the constructors
// [Install] replaces, so this is the only way such an error carries the
// request ID. It does the same as [github.com/hochfrequenz/btpingo/ginpingo.AbortError]
// for gin minus the logging: log the underlying error yourself if the
// operator needs it.
//
// It works without [Install].
func Error(ctx context.Context, status int, code btpingo.ErrorCode, msg string) *ErrorResponse {
	rid := ""
	if ctx != nil {
		rid = btpingo.RequestIDFromContext(ctx)
	}
	return NewError(status, code, msg, rid)
}

// CodeForStatus is the default code for an error huma raises itself,
// which has a status but no code: request validation, content
// negotiation, a body that cannot be read.
//
//   - 400, 408, 406, 415, 422 → [btpingo.CodeInvalidRequest] (408 is
//     reachable: huma raises it while reading a slow request body)
//   - 401 → [btpingo.CodeUnauthorized], 403 → [btpingo.CodeForbidden]
//   - 404 → [btpingo.CodeNotFound], 405 → [btpingo.CodeMethodNotAllowed]
//   - 413 → [btpingo.CodeRequestTooLarge]
//   - 502 → [btpingo.CodeUpstreamUnreachable]
//   - any other 5xx → [btpingo.CodeInternal], any other status →
//     [btpingo.CodeInvalidRequest]
//
// [WithStatusCode] adds or overrides entries for [Install].
func CodeForStatus(status int) btpingo.ErrorCode {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity,
		http.StatusNotAcceptable, http.StatusUnsupportedMediaType,
		http.StatusRequestTimeout:
		return btpingo.CodeInvalidRequest
	case http.StatusUnauthorized:
		return btpingo.CodeUnauthorized
	case http.StatusForbidden:
		return btpingo.CodeForbidden
	case http.StatusNotFound:
		return btpingo.CodeNotFound
	case http.StatusMethodNotAllowed:
		return btpingo.CodeMethodNotAllowed
	case http.StatusRequestEntityTooLarge:
		return btpingo.CodeRequestTooLarge
	case http.StatusBadGateway:
		return btpingo.CodeUpstreamUnreachable
	}
	if status >= http.StatusInternalServerError {
		return btpingo.CodeInternal
	}
	return btpingo.CodeInvalidRequest
}

// InstallOption configures [Install].
type InstallOption func(*installConfig)

type installConfig struct {
	codes map[int]btpingo.ErrorCode
}

// WithStatusCode maps status to code for errors huma raises itself,
// overriding [CodeForStatus] for that status. Use it for a domain code,
// for example a 429 raised through huma.NewError:
//
//	humapingo.Install(humapingo.WithStatusCode(http.StatusTooManyRequests, CodeTooManyRequests))
func WithStatusCode(status int, code btpingo.ErrorCode) InstallOption {
	return func(c *installConfig) { c.codes[status] = code }
}

func (c *installConfig) codeFor(status int) btpingo.ErrorCode {
	if code, ok := c.codes[status]; ok {
		return code
	}
	return CodeForStatus(status)
}

var installOnce sync.Once

// Install replaces huma.NewError and huma.NewErrorWithContext so that
// every error huma produces, its own validation errors included, is an
// [ErrorResponse] served as application/json. huma.NewErrorWithContext
// fills request_id from the request context; huma.NewError has no context
// and leaves it empty.
//
// The replacement is process-global and runs at most once (sync.Once):
// call Install from main before the first huma.Register, and never after
// the server starts. Options of any call after the first are ignored. See
// the package documentation for why.
func Install(opts ...InstallOption) {
	installOnce.Do(func() {
		cfg := &installConfig{codes: map[int]btpingo.ErrorCode{}}
		for _, opt := range opts {
			opt(cfg)
		}
		cfg.codes = maps.Clone(cfg.codes)
		huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
			return NewError(status, cfg.codeFor(status), envelopeMessage(msg, errs), "")
		}
		huma.NewErrorWithContext = func(ctx huma.Context, status int, msg string, errs ...error) huma.StatusError {
			rid := ""
			if ctx != nil {
				rid = btpingo.RequestIDFromContext(ctx.Context())
			}
			return NewError(status, cfg.codeFor(status), envelopeMessage(msg, errs), rid)
		}
	})
}

// maxValueChars caps an echoed request value, in runes, so a large
// request value cannot turn into an equally large message.
const maxValueChars = 200

// envelopeMessage folds the structured fields of huma.ErrorDetail values
// in errs into msg. Errors that are not huma.ErrorDetailer are dropped:
// their text is never sent to the client.
func envelopeMessage(msg string, errs []error) string {
	parts := make([]string, 0, len(errs))
	for _, err := range errs {
		var detailer huma.ErrorDetailer
		if err == nil || !errors.As(err, &detailer) {
			continue
		}
		d := detailer.ErrorDetail()
		if d == nil || d.Message == "" {
			continue
		}
		part := d.Message
		if d.Location != "" {
			part = d.Location + ": " + part
		}
		if v := renderValue(d); v != "" {
			part += " (got " + v + ")"
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return msg
	}
	if msg == "" {
		return strings.Join(parts, "; ")
	}
	return msg + ": " + strings.Join(parts, "; ")
}

// renderValue renders the value the caller sent as JSON, capped to
// maxValueChars runes, or "" when it should not be echoed. A value at
// location "body" is huma's copy of the whole request body on a decode
// failure; the caller has it already, and echoing it would amplify a
// large body into the response, so it is dropped.
func renderValue(d *huma.ErrorDetail) string {
	if d.Value == nil || d.Location == "body" {
		return ""
	}
	out, err := marshalPlain(d.Value)
	if err != nil {
		out = fmt.Sprintf("%v", d.Value)
	}
	return truncateRunes(out, maxValueChars)
}

// marshalPlain is json.Marshal without HTML escaping: the value is shown
// to a person as what they sent, and `<`, `>` and `&` must stay readable.
func marshalPlain(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// truncateRunes cuts s to at most limit runes and marks the cut; a cut
// JSON string gets its closing quote back.
func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	cut := string([]rune(s)[:limit]) + "…"
	if strings.HasPrefix(s, `"`) {
		cut += `"`
	}
	return cut
}
