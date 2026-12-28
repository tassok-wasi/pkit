// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestWrapUnwrapDEKRoundTrip(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	wrapped, err := WrapDEK(dek, "correct horse battery staple")
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if strings.Contains(wrapped, "correct horse battery staple") {
		t.Fatal("wrapped envelope must not contain the password")
	}

	got, err := UnwrapDEK(wrapped, "correct horse battery staple")
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unwrapped DEK does not match original")
	}

	if _, err := UnwrapDEK(wrapped, "wrong password"); err == nil {
		t.Fatal("expected error for wrong password")
	}
}

func TestWrapDEKRejectsInvalidInput(t *testing.T) {
	if _, err := WrapDEK(make([]byte, 16), "password"); err == nil {
		t.Fatal("expected error for short DEK")
	}
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	if _, err := WrapDEK(dek, ""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := UnwrapDEK("not-json", "password"); err == nil {
		t.Fatal("expected error for malformed envelope")
	}
}

func TestRewrapDEKKeepsSameDEK(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	wrapped, err := WrapDEK(dek, "old-password")
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	rewrapped, err := RewrapDEK(wrapped, "old-password", "new-password")
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if rewrapped == wrapped {
		t.Fatal("rewrapped envelope should use fresh salt/ciphertext")
	}
	if _, err := UnwrapDEK(rewrapped, "old-password"); err == nil {
		t.Fatal("old password should no longer unwrap DEK")
	}
	got, err := UnwrapDEK(rewrapped, "new-password")
	if err != nil {
		t.Fatalf("UnwrapDEK with new password: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("rewrap changed the DEK")
	}
}

func TestActiveDEKLifecycle(t *testing.T) {
	previous, _ := GetActiveDEK()
	defer func() {
		if len(previous) == DEKSize {
			_ = SetActiveDEK(previous)
		} else {
			ClearActiveDEK()
		}
	}()

	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	if err := SetActiveDEK(dek); err != nil {
		t.Fatalf("SetActiveDEK: %v", err)
	}
	got, err := GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("active DEK mismatch")
	}
	// Mutating the returned copy must not affect the active key.
	got[0] ^= 0xff
	again, err := GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK again: %v", err)
	}
	if !bytes.Equal(again, dek) {
		t.Fatal("GetActiveDEK returned an alias to internal state")
	}

	ClearActiveDEK()
	if _, err := GetActiveDEK(); err == nil {
		t.Fatal("expected error after clearing active DEK")
	}
}
