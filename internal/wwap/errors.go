// Package wwap implements WWAP Core, the forms of the records of WWAP Mesh and
// the decision rules of WWAP Trade (version 1, draft 1) from the text alone, with the Go standard library only.
package wwap

import (
	"errors"
	"fmt"
	"time"
)

// Codes of core.md section 10.
const (
	Malformed            = "MALFORMED"
	UnsupportedRecord    = "UNSUPPORTED_RECORD"
	UnsupportedProfile   = "UNSUPPORTED_PROFILE"
	UnsupportedCritical  = "UNSUPPORTED_CRITICAL"
	UnsupportedSuite     = "UNSUPPORTED_SUITE"
	SignatureInvalid     = "SIGNATURE_INVALID"
	IdentityForked       = "IDENTITY_FORKED"
	NotAuthorized        = "NOT_AUTHORIZED"
	BindingMismatch      = "BINDING_MISMATCH"
	AssetMismatch        = "ASSET_MISMATCH"
	UseNotOffered        = "USE_NOT_OFFERED"
	NotAvailable         = "NOT_AVAILABLE"
	NotCurrent           = "NOT_CURRENT"
	QuoteExpired         = "QUOTE_EXPIRED"
	LimitTooLow          = "LIMIT_TOO_LOW"
	FundsNotAvailable    = "FUNDS_NOT_AVAILABLE"
	OperationKeyConflict = "OPERATION_KEY_CONFLICT"
	OperationNotFound    = "OPERATION_NOT_FOUND"
	TooLarge             = "TOO_LARGE"
	Busy                 = "BUSY"
)

// Codes of mesh.md section 12, and BOOK_CONFLICT, which MSH-065 takes from WWAP
// Ledger.
const (
	NotHeld         = "NOT_HELD"
	NotWanted       = "NOT_WANTED"
	EvidenceMissing = "EVIDENCE_MISSING"
	BookConflict    = "BOOK_CONFLICT"
)

// Error is a refusal with a registered code and the members of WIR-046.
type Error struct {
	Code         string
	Msg          string
	Missing      []string
	OperationKey string
	ProviderTime time.Time
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Refuse makes a refusal with a registered code for other packages.
func Refuse(code, format string, a ...any) error { return fail(code, format, a...) }

// CodeOf gives the registered code of an error, or "" for nil.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "INTERNAL"
}
