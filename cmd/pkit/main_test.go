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

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
)

func TestApplyColorArgs(t *testing.T) {
	old := ui.ColorMode()
	defer ui.SetColorMode(old)

	ui.SetColorMode("auto")
	applyColorArgs([]string{"--no-color"})
	if ui.ColorMode() != "never" {
		t.Fatalf("--no-color mode = %q", ui.ColorMode())
	}
	applyColorArgs([]string{"--color=always"})
	if ui.ColorMode() != "always" {
		t.Fatalf("--color=always mode = %q", ui.ColorMode())
	}
	applyColorArgs([]string{"--color", "never"})
	if ui.ColorMode() != "never" {
		t.Fatalf("--color never mode = %q", ui.ColorMode())
	}
	applyColorArgs([]string{"--color"})
	if ui.ColorMode() != "never" {
		t.Fatalf("dangling --color changed mode to %q", ui.ColorMode())
	}
}

func TestOpenUnlockedServiceMissingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	conn, svc, err := openUnlockedService(context.Background(), path)
	if err == nil {
		t.Fatal("openUnlockedService missing DB error = nil, want error")
	}
	if !strings.Contains(err.Error(), "pkit init") {
		t.Fatalf("error = %q, want init hint", err)
	}
	if conn != nil || svc != nil {
		t.Fatal("expected nil connection and service on error")
	}
}
