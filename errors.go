// Package dnsx serves address records and manages a local DNS resolver.
package dnsx

import "errors"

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
