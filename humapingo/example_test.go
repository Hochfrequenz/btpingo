package humapingo_test

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/ginpingo"
	"github.com/hochfrequenz/btpingo/humapingo"
)

// A domain code, declared in the service's own package.
const CodeInvoiceLocked btpingo.ErrorCode = "invoice_locked"

type invoiceInput struct {
	ID string `path:"id" maxLength:"10"`
}

type invoiceOutput struct {
	Body struct {
		ID string `json:"id"`
	}
}

// Example wires the envelope into a huma API on gin. It has no Output
// comment, so `go test` compiles it but does not run it.
func Example() {
	// Once, before the first huma.Register: huma reads its error
	// constructor at registration to publish the error schema.
	humapingo.Install()

	r := gin.New()
	r.Use(ginpingo.RequestID()) // fills request_id in every envelope
	cfg := huma.DefaultConfig("Invoices", "1.0.0")
	api := humagin.New(r, cfg)

	huma.Register(api, huma.Operation{
		OperationID: "get-invoice", Method: http.MethodGet, Path: "/invoices/{id}",
	}, func(ctx context.Context, in *invoiceInput) (*invoiceOutput, error) {
		if in.ID == "INV-0000" {
			// Not huma.Error409Conflict: that has no context and leaves
			// request_id empty.
			return nil, humapingo.Error(ctx, http.StatusConflict, CodeInvoiceLocked, "invoice is locked")
		}
		out := &invoiceOutput{}
		out.Body.ID = in.ID
		return out, nil
	})

	_ = http.ListenAndServe(":8080", r)
}
