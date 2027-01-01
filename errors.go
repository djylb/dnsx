// Package dnsx serves DNS records and manages a local DNS resolver.
package dnsx

import (
	"errors"
	"strings"
)

// ErrInvalid identifies invalid configuration.
var ErrInvalid = errors.New("dnsx: invalid configuration")

var (
	errRequired          = errors.New("required")
	errNegative          = errors.New("must be nonnegative")
	errLoopback          = errors.New("must be loopback")
	errEmpty             = errors.New("must be nonempty")
	errDNSName           = errors.New("invalid DNS name")
	errDNSSuffix         = errors.New("invalid DNS suffix")
	errLoopbackPrefix    = errors.New("must be an IPv4 loopback prefix with usable addresses")
	errOutsidePool       = errors.New("address outside usable pool")
	errInvalidLeaseKey   = errors.New("key must be comparable and equal to itself")
	errDuplicateAddress  = errors.New("duplicate address")
	errDuplicateKey      = errors.New("duplicate key")
	errInvalidKey        = errors.New("must be comparable and equal to itself")
	errSocketRequired    = errors.New("at least one UDP or TCP socket is required")
	errSystemPort        = errors.New("the system DNS rules cannot name a port other than 53")
	errResolverFileOwned = errors.New("is owned by another process")
)

// FieldError identifies an invalid configuration field.
type FieldError struct {
	Err   error
	Field string
}

// Error identifies the field and describes its validation failure.
func (e *FieldError) Error() string { return "dnsx: " + e.Field + ": " + e.Err.Error() }

// Unwrap returns the cause of the validation failure.
func (e *FieldError) Unwrap() error { return e.Err }

// Is reports whether target is ErrInvalid.
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

// ErrClosed reports an operation that requires an open system DNS adapter.
var ErrClosed = errors.New("dnsx: closed")

// Errors contains the configuration errors found in one validation pass.
type Errors []*FieldError

// Error lists the fields and their failures in validation order.
func (es Errors) Error() string {
	var b strings.Builder
	b.WriteString("dnsx: ")
	for i, e := range es {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(e.Field)
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the individual field errors in validation order.
func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

// Is reports whether es contains configuration errors and target is ErrInvalid.
func (es Errors) Is(target error) bool { return len(es) != 0 && target == ErrInvalid }
