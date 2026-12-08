// Package sapclient holds the sap-client rules of btpingo.WithSAPClient,
// shared with btpingotest.HandlerCaller so the fake adds and rejects
// exactly what the real Service does. Sentinel errors belong to package
// btpingo and are handed in by the caller.
package sapclient

import (
	"fmt"
	"net/http"
	"strings"
)

// Param is the name of the query parameter, and of the header, by
// which an ICF node selects the client it logs the user on in.
const Param = "sap-client"

// Valid reports whether client is exactly three ASCII digits. It is
// kept as text, so "010" keeps its leading zero.
func Valid(client string) bool {
	if len(client) != 3 {
		return false
	}
	for i := 0; i < len(client); i++ {
		if client[i] < '0' || client[i] > '9' {
			return false
		}
	}
	return true
}

// InPath reports whether the query of path already names sap-client
// (any case, with or without a value). A fragment is ignored.
func InPath(path string) bool {
	path, _, _ = strings.Cut(path, "#")
	_, query, ok := strings.Cut(path, "?")
	if !ok {
		return false
	}
	for _, part := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(part, "=")
		if strings.EqualFold(name, Param) {
			return true
		}
	}
	return false
}

// InHeaders reports whether headers carry a sap-client header with at
// least one value, under any spelling of its name.
func InHeaders(headers http.Header) bool {
	for k, vs := range headers {
		if len(vs) > 0 && strings.EqualFold(k, Param) {
			return true
		}
	}
	return false
}

// Append adds sap-client=client to the query of path: with "?" when
// path has no query yet, with "&" otherwise. A fragment stays at the
// end, so the parameter is not swallowed by it.
func Append(path, client string) string {
	path, frag, hasFrag := strings.Cut(path, "#")
	switch {
	case !strings.Contains(path, "?"):
		path += "?"
	case !strings.HasSuffix(path, "?") && !strings.HasSuffix(path, "&"):
		path += "&"
	}
	path += Param + "=" + client
	if hasFrag {
		path += "#" + frag
	}
	return path
}

// Apply returns path with sap-client=client appended. It refuses,
// wrapping errConflict, when the caller already supplied a sap-client,
// in the path's query or as a header: a second value would either be
// sent twice or override the configured one, and which one the ICF
// node then uses is not something a caller should have to know.
func Apply(path string, headers http.Header, client string, errConflict error) (string, error) {
	if InPath(path) {
		return "", fmt.Errorf("%w: path %q already carries %s", errConflict, path, Param)
	}
	if InHeaders(headers) {
		return "", fmt.Errorf("%w: a %s header was supplied", errConflict, Param)
	}
	return Append(path, client), nil
}
