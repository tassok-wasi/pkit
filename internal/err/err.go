// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package err provides small structured error kinds shared across the app.
package err

import (
	"errors"
	"fmt"
)

// Kind classifies application errors so callers (including the GUI) do not
// need to parse error strings.
type Kind string

const (
	KindNotFound    Kind = "not_found"
	KindConflict    Kind = "conflict"
	KindInUse       Kind = "in_use"
	KindValidation  Kind = "validation"
	KindUnsupported Kind = "unsupported"
	KindInternal    Kind = "internal"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrConflict    = errors.New("conflict")
	ErrInUse       = errors.New("in use")
	ErrValidation  = errors.New("validation failed")
	ErrUnsupported = errors.New("unsupported")
	ErrInternal    = errors.New("internal error")
)

// Error carries a Kind, a user-facing message, and an optional cause.
type Error struct {
	Kind    Kind
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Message == "" && e.Cause != nil {
		return e.Cause.Error()
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Cause }

func (e *Error) Is(target error) bool {
	switch e.Kind {
	case KindNotFound:
		return target == ErrNotFound
	case KindConflict:
		return target == ErrConflict
	case KindInUse:
		return target == ErrInUse
	case KindValidation:
		return target == ErrValidation
	case KindUnsupported:
		return target == ErrUnsupported
	case KindInternal:
		return target == ErrInternal
	default:
		return false
	}
}

// New creates a classified error without an underlying cause.
func New(kind Kind, format string, args ...any) error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...)}
}

// Wrap creates a classified error that preserves the underlying cause.
func Wrap(kind Kind, cause error, format string, args ...any) error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...), Cause: cause}
}

// NotFound creates a not-found error.
func NotFound(format string, args ...any) error {
	return New(KindNotFound, format, args...)
}

// Conflict creates a uniqueness/conflict error.
func Conflict(format string, args ...any) error {
	return New(KindConflict, format, args...)
}

// InUse creates an error for records blocked by references.
func InUse(format string, args ...any) error {
	return New(KindInUse, format, args...)
}

// Validation creates an invalid-input error.
func Validation(format string, args ...any) error {
	return New(KindValidation, format, args...)
}

// Unsupported creates an unsupported-operation/format error.
func Unsupported(format string, args ...any) error {
	return New(KindUnsupported, format, args...)
}

// Internal creates an internal error with an underlying cause.
func Internal(cause error, format string, args ...any) error {
	return Wrap(KindInternal, cause, format, args...)
}

// KindOf extracts the Kind from err, if any.
func KindOf(err error) (Kind, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind, true
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return KindNotFound, true
	case errors.Is(err, ErrConflict):
		return KindConflict, true
	case errors.Is(err, ErrInUse):
		return KindInUse, true
	case errors.Is(err, ErrValidation):
		return KindValidation, true
	case errors.Is(err, ErrUnsupported):
		return KindUnsupported, true
	case errors.Is(err, ErrInternal):
		return KindInternal, true
	default:
		return "", false
	}
}

// IsKind reports whether err has the given Kind.
func IsKind(err error, kind Kind) bool {
	k, ok := KindOf(err)
	return ok && k == kind
}
