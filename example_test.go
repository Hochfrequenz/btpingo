package btpingo_test

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/hochfrequenz/btpingo"
)

// A service's own error codes: constants of type btpingo.ErrorCode in the
// service's package, lowercase snake_case, never a built-in name.
const (
	CodeInvoiceLocked   btpingo.ErrorCode = "invoice_locked"
	CodeInvoiceArchived btpingo.ErrorCode = "invoice_archived"
)

// serviceCodes is every code the service emits, built-in and domain. A
// test can assert that each code a handler returns is in this list, and an
// OpenAPI schema can list it as the enum of `code`.
var serviceCodes = []btpingo.ErrorCode{
	btpingo.CodeInvalidRequest, btpingo.CodeNotFound, btpingo.CodeInternal,
	CodeInvoiceLocked, CodeInvoiceArchived,
}

// ExampleErrorCode declares a domain code and shows the envelope a writer
// (ginpingo.AbortError or humapingo.Error) produces with it.
func ExampleErrorCode() {
	env := btpingo.ErrorEnvelope{Error: btpingo.ErrorDetail{
		Code:      CodeInvoiceLocked,
		Message:   "invoice is locked by a running payment run",
		RequestID: "7f3c1a9b2e4d5068",
	}}
	body, _ := json.Marshal(env)
	fmt.Println(string(body))
	fmt.Println(slices.Contains(serviceCodes, env.Error.Code))
	// Output:
	// {"error":{"code":"invoice_locked","message":"invoice is locked by a running payment run","request_id":"7f3c1a9b2e4d5068"}}
	// true
}
