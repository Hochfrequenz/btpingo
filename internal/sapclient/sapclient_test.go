package sapclient

import (
	"errors"
	"net/http"
	"testing"
)

func TestValid(t *testing.T) {
	for _, c := range []string{"000", "001", "010", "999"} {
		if !Valid(c) {
			t.Errorf("Valid(%q) = false, want true", c)
		}
	}
	for _, c := range []string{"", "1", "01", "0001", "1a0", " 01", "01 ", "-01", "١٢٣"} {
		if Valid(c) {
			t.Errorf("Valid(%q) = true, want false", c)
		}
	}
}

func TestAppend(t *testing.T) {
	cases := map[string]string{
		"":                 "?sap-client=010",
		"/x":               "/x?sap-client=010",
		"/x?":              "/x?sap-client=010",
		"/x?a=1":           "/x?a=1&sap-client=010",
		"/x?a=1&":          "/x?a=1&sap-client=010",
		"/x#frag":          "/x?sap-client=010#frag",
		"/x?a=1#frag?b=2":  "/x?a=1&sap-client=010#frag?b=2",
		"/x?a=sap-client":  "/x?a=sap-client&sap-client=010",
		"/x?my-sap-client": "/x?my-sap-client&sap-client=010",
	}
	for in, want := range cases {
		if got := Append(in, "010"); got != want {
			t.Errorf("Append(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInPath(t *testing.T) {
	yes := []string{"/x?sap-client=001", "/x?a=1&sap-client=001", "/x?SAP-Client=001", "/x?sap-client", "/x?sap-client=", "/x?a&sap-client=1#f"}
	for _, p := range yes {
		if !InPath(p) {
			t.Errorf("InPath(%q) = false, want true", p)
		}
	}
	no := []string{"", "/x", "/sap-client", "/x?a=sap-client", "/x?my-sap-client=1", "/x#?sap-client=1", "/x?sap-clientx=1"}
	for _, p := range no {
		if InPath(p) {
			t.Errorf("InPath(%q) = true, want false", p)
		}
	}
}

func TestApply(t *testing.T) {
	errConflict := errors.New("conflict")

	got, err := Apply("/x?a=1", http.Header{"Accept": {"*/*"}}, "001", errConflict)
	if err != nil || got != "/x?a=1&sap-client=001" {
		t.Fatalf("Apply = %q, %v", got, err)
	}
	if _, err := Apply("/x?sap-client=002", nil, "001", errConflict); !errors.Is(err, errConflict) {
		t.Errorf("path with sap-client: err = %v, want errConflict", err)
	}
	// A header map built as a literal keeps its non-canonical key.
	if _, err := Apply("/x", http.Header{"Sap-Client": nil}, "001", errConflict); err != nil {
		t.Errorf("header without values: err = %v, want nil", err)
	}
	for _, h := range []http.Header{{"sap-client": {"002"}}, {"Sap-Client": {"002"}}} {
		if _, err := Apply("/x", h, "001", errConflict); !errors.Is(err, errConflict) {
			t.Errorf("header %v: err = %v, want errConflict", h, err)
		}
	}
}
