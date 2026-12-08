package humapingo

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"
	"github.com/danielgtaylor/huma/v2"
)

func Test_envelopeMessage(t *testing.T) {
	long := strings.Repeat("ä", maxValueChars+50)
	tests := []struct {
		name string
		msg  string
		errs []error
		want string
	}{
		{"no errs", "validation failed", nil, "validation failed"},
		{"non-detailer is dropped, never stringified", "boom",
			[]error{errors.New("sensitive: host=internal")}, "boom"},
		{"nil err is skipped", "boom", []error{nil}, "boom"},
		{"detail with location and value", "validation failed",
			[]error{&huma.ErrorDetail{Location: "query.limit", Message: "expected number >= 1", Value: 0}},
			"validation failed: query.limit: expected number >= 1 (got 0)"},
		{"wrapped detailer is found", "validation failed",
			[]error{fmt.Errorf("wrap: %w", &huma.ErrorDetail{Location: "path.id", Message: "too long"})},
			"validation failed: path.id: too long"},
		{"whole body is never echoed", "validation failed",
			[]error{&huma.ErrorDetail{Location: "body", Message: "unexpected end of JSON input", Value: "{\"a\":"}},
			"validation failed: body: unexpected end of JSON input"},
		{"body field value is echoed", "validation failed",
			[]error{&huma.ErrorDetail{Location: "body.table", Message: "expected string", Value: 42}},
			"validation failed: body.table: expected string (got 42)"},
		{"no HTML escaping", "validation failed",
			[]error{&huma.ErrorDetail{Location: "query.filter", Message: "invalid", Value: "a<1 & b>2"}},
			`validation failed: query.filter: invalid (got "a<1 & b>2")`},
		{"several details", "",
			[]error{&huma.ErrorDetail{Message: "a"}, &huma.ErrorDetail{Message: "b"}},
			"a; b"},
		{"empty detail message is skipped", "m", []error{&huma.ErrorDetail{Location: "x"}}, "m"},
		{"value is capped in runes, closing quote kept", "m",
			[]error{&huma.ErrorDetail{Location: "query.q", Message: "bad", Value: long}},
			"m: query.q: bad (got \"" + strings.Repeat("ä", maxValueChars-1) + "…\")"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			then.AssertThat(t, envelopeMessage(tc.msg, tc.errs), is.EqualTo(tc.want))
		})
	}
}

func Test_renderValue_UnmarshalableFallsBack(t *testing.T) {
	got := renderValue(&huma.ErrorDetail{Location: "query.x", Value: make(chan int)})
	then.AssertThat(t, got != "", is.True())
}

func Test_fold_DomainErrorAndDropped(t *testing.T) {
	plain := errors.New("sensitive: host=internal")
	msg, code, dropped := fold(409, "validation failed", []error{
		NewError(409, "invoice_locked", "invoice is locked", ""),
		&huma.ErrorDetail{Location: "path.id", Message: "too long"},
		plain,
	})
	then.AssertThat(t, msg, is.EqualTo("invoice is locked; path.id: too long"))
	then.AssertThat(t, string(code), is.EqualTo("invoice_locked"))
	then.AssertThat(t, len(dropped), is.EqualTo(1))
	then.AssertThat(t, dropped[0] == plain, is.True())
}

func Test_fold_CodeFollowsResponseStatus(t *testing.T) {
	errs := []error{
		NewError(429, "too_many_requests", "slow down", ""),
		NewError(409, "invoice_locked", "invoice is locked", ""),
	}
	_, code, _ := fold(429, "validation failed", errs)
	then.AssertThat(t, string(code), is.EqualTo("too_many_requests"))
	// No error with the response's status: the last one's code.
	_, code, _ = fold(500, "validation failed", errs)
	then.AssertThat(t, string(code), is.EqualTo("invoice_locked"))
}
