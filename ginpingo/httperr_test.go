package ginpingo_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"
	"github.com/gin-gonic/gin"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/ginpingo"
)

// Test_AbortError_WritesEnvelopeAndLeaksNothing is the core contract:
// the response body is the typed envelope, the underlying Go error is
// not in the body, and the handler chain is aborted.
func Test_AbortError_WritesEnvelopeAndLeaksNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/boom", func(c *gin.Context) {
		ginpingo.AbortError(c, http.StatusBadGateway, btpingo.CodeUpstreamUnreachable,
			"on-premise call failed",
			errors.New("sensitive: sap-host unreachable; internal token=abcd1234"))
	})
	r.GET("/never", func(c *gin.Context) {
		// If AbortError did not call Abort, this would run after /boom's
		// middleware-style invocation — asserting it isn't is a job for
		// a separate middleware chain test. Kept as a safety net only.
		t.Fatal("should never run")
	})

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusBadGateway))
	then.AssertThat(t, w.Header().Get("Content-Type"),
		is.EqualTo("application/json; charset=utf-8"))

	var env btpingo.ErrorEnvelope
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &env), is.Nil())
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeUpstreamUnreachable))
	then.AssertThat(t, env.Error.Message, is.EqualTo("on-premise call failed"))
	// No request ID middleware installed, so the field is omitted.
	then.AssertThat(t, env.Error.RequestID, is.EqualTo(""))
	// The crucial assertion: the underlying err.Error() must not be
	// anywhere in the response body.
	then.AssertThat(t, strings.Contains(w.Body.String(), "sensitive"),
		is.False())
	then.AssertThat(t, strings.Contains(w.Body.String(), "abcd1234"),
		is.False())
}

// Test_AbortError_IncludesRequestIDWhenSet mirrors how the RequestID
// middleware populates c.Set(ginpingo.RequestIDContextKey, ...).
// Pinning the behaviour here keeps AbortError's request-ID propagation
// independent of the middleware itself.
func Test_AbortError_IncludesRequestIDWhenSet(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(ginpingo.RequestIDContextKey, "rid-42"); c.Next() })
	r.GET("/boom", func(c *gin.Context) {
		ginpingo.AbortError(c, http.StatusUnauthorized, btpingo.CodeUnauthorized,
			"missing bearer token", nil)
	})

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	var env btpingo.ErrorEnvelope
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &env), is.Nil())
	then.AssertThat(t, env.Error.RequestID, is.EqualTo("rid-42"))
}

// captureSlog routes the default slog logger into a buffer for one test.
// Tests using it must not run in parallel.
func captureSlog(t *testing.T) *strings.Builder {
	t.Helper()
	var buf strings.Builder
	old, oldWriter, oldFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		// slog.SetDefault redirects the log package too, and restoring
		// the built-in default logger does not undo that.
		slog.SetDefault(old)
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	})
	return &buf
}

// logLines decodes the JSON log lines of captureSlog.
func logLines(t *testing.T, buf *strings.Builder) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		then.AssertThat(t, json.Unmarshal([]byte(line), &m), is.Nil())
		out = append(out, m)
	}
	return out
}

// serveAbort runs AbortError with err under a request whose context is ctx.
func serveAbort(t *testing.T, ctx context.Context, err error) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(ginpingo.RequestIDContextKey, "rid-gone"); c.Next() })
	r.GET("/boom", func(c *gin.Context) {
		ginpingo.AbortError(c, http.StatusBadGateway, btpingo.CodeUpstreamUnreachable,
			"on-premise call failed", err)
	})
	req := httptest.NewRequest(http.MethodGet, "/boom", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func Test_AbortError_GoneClient_InfoNoBody499(t *testing.T) {
	logs := captureSlog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	w := serveAbort(t, ctx, fmt.Errorf("on-premise call: %w", context.Canceled))

	then.AssertThat(t, w.Code, is.EqualTo(btpingo.StatusClientClosedRequest))
	then.AssertThat(t, w.Body.Len(), is.EqualTo(0))
	lines := logLines(t, logs)
	then.AssertThat(t, len(lines), is.EqualTo(1))
	then.AssertThat(t, lines[0]["level"], is.EqualTo[any]("INFO"))
	then.AssertThat(t, lines[0]["msg"], is.EqualTo[any]("client disconnected"))
	then.AssertThat(t, lines[0]["request_id"], is.EqualTo[any]("rid-gone"))
	then.AssertThat(t, lines[0]["status"], is.EqualTo[any](float64(http.StatusBadGateway)))
}

func Test_AbortError_CanceledWithLiveClient_StillAnError(t *testing.T) {
	logs := captureSlog(t)

	w := serveAbort(t, context.Background(), fmt.Errorf("on-premise call: %w", context.Canceled))

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusBadGateway))
	var env btpingo.ErrorEnvelope
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &env), is.Nil())
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeUpstreamUnreachable))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo("rid-gone"))
	lines := logLines(t, logs)
	then.AssertThat(t, len(lines), is.EqualTo(1))
	then.AssertThat(t, lines[0]["level"], is.EqualTo[any]("ERROR"))
	then.AssertThat(t, lines[0]["msg"], is.EqualTo[any]("api error"))
}

func Test_AbortError_DeadlineExceededWithCancelledClient_StillAnError(t *testing.T) {
	logs := captureSlog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	w := serveAbort(t, ctx, fmt.Errorf("on-premise call: %w", context.DeadlineExceeded))

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusBadGateway))
	then.AssertThat(t, w.Body.Len() > 0, is.True())
	lines := logLines(t, logs)
	then.AssertThat(t, len(lines), is.EqualTo(1))
	then.AssertThat(t, lines[0]["level"], is.EqualTo[any]("ERROR"))
}

// Test_AbortError_GoneClient_AbortsChain: the 499 path still aborts, so a
// handler after AbortError in the same chain does not run.
func Test_AbortError_GoneClient_AbortsChain(t *testing.T) {
	_ = captureSlog(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	ran := false
	r.GET("/boom", func(c *gin.Context) {
		ginpingo.AbortError(c, http.StatusBadGateway, btpingo.CodeUpstreamUnreachable,
			"on-premise call failed", context.Canceled)
	}, func(c *gin.Context) { ran = true })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/boom", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	then.AssertThat(t, ran, is.False())
	then.AssertThat(t, w.Code, is.EqualTo(btpingo.StatusClientClosedRequest))
}
