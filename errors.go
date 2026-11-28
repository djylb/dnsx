// Package dnsx serves address records and manages a local DNS resolver.
package dnsx

import (
	"errors"
	"strings"
)

// ErrInvalid identifies invalid configuration.
var ErrInvalid = errors.New("dnsx: invalid configuration")

// FieldError identifies an invalid configuration field.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string        { return "dnsx: " + e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error        { return e.Err }
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

// ErrClosed reports an operation that requires an open system DNS adapter.
var ErrClosed = errors.New("dnsx: closed")

// Errors contains the configuration errors found in one validation pass.
type Errors []*FieldError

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

func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

func (es Errors) Is(target error) bool { return len(es) != 0 && target == ErrInvalid }
