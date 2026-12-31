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

package err

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorFormattingAndUnwrap(t *testing.T) {
	cause := errors.New("boom")
	err := Wrap(KindInternal, cause, "operation failed: %d", 1)
	if err.Error() != "operation failed: 1" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Fatal("expected wrapped cause to be discoverable")
	}
	if !errors.Is(err, ErrInternal) {
		t.Fatal("expected ErrInternal sentinel match")
	}
	if errors.Unwrap(err) != cause {
		t.Fatalf("Unwrap() = %v, want %v", errors.Unwrap(err), cause)
	}

	emptyMsg := &Error{Kind: KindValidation, Cause: cause}
	if emptyMsg.Error() != "boom" {
		t.Fatalf("empty message Error() = %q, want cause text", emptyMsg.Error())
	}
	if (&Error{Kind: KindValidation}).Error() != "" {
		t.Fatal("expected empty error text for empty error")
	}
}

func TestKindHelpers(t *testing.T) {
	cases := []struct {
		kind Kind
		err  error
		sent error
	}{
		{KindNotFound, NotFound("x"), ErrNotFound},
		{KindConflict, Conflict("x"), ErrConflict},
		{KindInUse, InUse("x"), ErrInUse},
		{KindValidation, Validation("x"), ErrValidation},
		{KindUnsupported, Unsupported("x"), ErrUnsupported},
		{KindInternal, Internal(errors.New("x"), "y"), ErrInternal},
	}
	for _, tc := range cases {
		if !errors.Is(tc.err, tc.sent) {
			t.Errorf("%s: errors.Is(%v, sentinel) = false", tc.kind, tc.err)
		}
		if !IsKind(tc.err, tc.kind) {
			t.Errorf("%s: IsKind = false", tc.kind)
		}
		got, ok := KindOf(tc.err)
		if !ok || got != tc.kind {
			t.Errorf("%s: KindOf = %q, %v", tc.kind, got, ok)
		}
		wrapped := fmt.Errorf("outer: %w", tc.err)
		if !IsKind(wrapped, tc.kind) {
			t.Errorf("%s: IsKind on wrapped error = false", tc.kind)
		}
	}

	if _, ok := KindOf(errors.New("plain")); ok {
		t.Fatal("plain error should not have a kind")
	}
	if IsKind(errors.New("plain"), KindValidation) {
		t.Fatal("plain error must not match a kind")
	}
	if IsKind(&Error{Kind: "unknown"}, KindValidation) {
		t.Fatal("unknown kind must not match validation")
	}
	if (&Error{Kind: "unknown"}).Is(ErrValidation) {
		t.Fatal("unknown kind must not match sentinel")
	}
}
