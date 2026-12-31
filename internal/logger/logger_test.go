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

package logger

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	return string(data)
}

func TestLevelFiltering(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)

	out := captureStderr(t, func() {
		SetLevel(LevelWarn)
		Debug("debug-hidden")
		Info("info-hidden")
		Warn("warn-visible")
		Error("error-visible")
	})
	if strings.Contains(out, "debug-hidden") || strings.Contains(out, "info-hidden") {
		t.Fatalf("low-level messages leaked: %s", out)
	}
	if !strings.Contains(out, "warn-visible") || !strings.Contains(out, "error-visible") {
		t.Fatalf("expected warn/error output, got: %s", out)
	}

	out = captureStderr(t, func() {
		SetLevel(LevelDebug)
		Debug("debug-visible")
		Info("info-visible")
	})
	if !strings.Contains(out, "debug-visible") || !strings.Contains(out, "info-visible") {
		t.Fatalf("expected debug/info output, got: %s", out)
	}
}

func TestLevelConstants(t *testing.T) {
	if LevelDebug != slog.LevelDebug || LevelInfo != slog.LevelInfo || LevelWarn != slog.LevelWarn || LevelError != slog.LevelError {
		t.Fatal("level constants must match slog levels")
	}
}
