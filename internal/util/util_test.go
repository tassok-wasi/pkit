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

package util

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSplitCSV(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"whitespace only", "   ", nil},
		{"single value", "alpha", []string{"alpha"}},
		{"multiple values", "alpha,beta,gamma", []string{"alpha", "beta", "gamma"}},
		{"trims surrounding spaces", " alpha , beta , gamma ", []string{"alpha", "beta", "gamma"}},
		{"skips empty segments", "alpha,,beta", []string{"alpha", "beta"}},
		{"skips trailing comma", "alpha,beta,", []string{"alpha", "beta"}},
		{"skips leading comma", ",alpha", []string{"alpha"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SplitCSV(tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("SplitCSV(%q) = %#v, want %#v", tt.in, got, tt.want)
			}
		})
	}
}

func TestToSnakeCase(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lowercase", "hello", "hello"},
		{"uppercase", "HELLO", "hello"},
		{"spaces", "Hello World", "hello_world"},
		{"hyphens", "Hello-World", "hello_world"},
		{"underscores preserved as single", "Hello_World", "hello_world"},
		{"mixed separators collapse", "Hello - _ World", "hello_world"},
		{"trims leading and trailing whitespace", "   Hello World   ", "hello_world"},
		{"multiple spaces collapse", "Hello    World", "hello_world"},
		{"other special chars are kept", "Hello!World", "hello!world"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ToSnakeCase(tt.in)
			if got != tt.want {
				t.Fatalf("ToSnakeCase(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		fallback string
		want     string
	}{
		{"plain", "report", "fallback", "report"},
		{"keeps allowed chars", "my-file_1.2", "fallback", "my-file_1.2"},
		{"strips path traversal", "../../etc/passwd", "fallback", "etcpasswd"},
		{"strips forward slashes", "a/b/c", "fallback", "abc"},
		{"strips backslashes", `a\b\c`, "fallback", "abc"},
		{"strips disallowed chars", "a@b#c$d", "fallback", "abcd"},
		{"trims whitespace", "   spaced   ", "fallback", "spaced"},
		{"empty falls back", "", "fallback", "fallback"},
		{"dot falls back", ".", "fallback", "fallback"},
		{"double dot falls back", "..", "fallback", "fallback"},
		{"only disallowed falls back", "@#$", "fallback", "fallback"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeFilename(tt.input, tt.fallback)
			if got != tt.want {
				t.Fatalf("SanitizeFilename(%q, %q) = %q, want %q", tt.input, tt.fallback, got, tt.want)
			}
		})
	}
}

func TestSanitizeFilenameTruncatesLongInput(t *testing.T) {
	long := strings.Repeat("a", 300)
	got := SanitizeFilename(long, "fallback")
	if len(got) != 200 {
		t.Fatalf("expected length 200, got %d", len(got))
	}
	if got != strings.Repeat("a", 200) {
		t.Fatalf("unexpected truncated value: %q", got)
	}
}

func TestParseTTLToHours(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{"hours", "1000h", 1000, false},
		{"days", "30d", 720, false},
		{"years", "10y", 87600, false},
		{"single hour", "1h", 1, false},
		{"zero hours", "0h", 0, true},
		{"negative hours", "-5h", 0, true},
		{"unsupported unit", "10m", 0, true},
		{"missing unit", "10", 0, true},
		{"missing number", "h", 0, true},
		{"empty", "", 0, true},
		{"garbage", "abc", 0, true},
		{"decimal", "1.5h", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTTLToHours(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseTTLToHours(%q) expected error, got %d", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTTLToHours(%q) unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("ParseTTLToHours(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestJoinHomeDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}

	t.Run("expands tilde prefix", func(t *testing.T) {
		got, err := JoinHomeDir("~/certs/root.pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(home, "certs/root.pem")
		if got != want {
			t.Fatalf("JoinHomeDir = %q, want %q", got, want)
		}
	})

	t.Run("leaves absolute path untouched", func(t *testing.T) {
		in := "/var/lib/certs/root.pem"
		got, err := JoinHomeDir(in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != in {
			t.Fatalf("JoinHomeDir = %q, want %q", got, in)
		}
	})

	t.Run("leaves bare tilde untouched", func(t *testing.T) {
		got, err := JoinHomeDir("~")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "~" {
			t.Fatalf("JoinHomeDir = %q, want %q", got, "~")
		}
	})

	t.Run("leaves relative path untouched", func(t *testing.T) {
		got, err := JoinHomeDir("certs/root.pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "certs/root.pem" {
			t.Fatalf("JoinHomeDir = %q, want %q", got, "certs/root.pem")
		}
	})
}

func TestResolveDestinationPath(t *testing.T) {
	t.Run("empty input uses default filename", func(t *testing.T) {
		got, err := ResolveDestinationPath("", "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "mycert.pem" {
			t.Fatalf("got %q, want %q", got, "mycert.pem")
		}
	})

	t.Run("existing directory joins default filename", func(t *testing.T) {
		dir := t.TempDir()
		got, err := ResolveDestinationPath(dir, "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(dir, "mycert.pem")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("existing file is returned as-is", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "existing.pem")
		if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
			t.Fatalf("failed to create file: %v", err)
		}
		got, err := ResolveDestinationPath(file, "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != file {
			t.Fatalf("got %q, want %q", got, file)
		}
	})

	t.Run("trailing slash treated as directory", func(t *testing.T) {
		dir := t.TempDir()
		in := dir + string(os.PathSeparator)
		got, err := ResolveDestinationPath(in, "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(dir, "mycert.pem")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("path without extension treated as directory", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "subdir")
		got, err := ResolveDestinationPath(in, "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(in, "mycert.pem")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("path with extension returned as-is", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "output.pem")
		got, err := ResolveDestinationPath(in, "MyCert", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != in {
			t.Fatalf("got %q, want %q", got, in)
		}
	})

	t.Run("empty default name falls back", func(t *testing.T) {
		got, err := ResolveDestinationPath("", "", ".pem")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "exported_item.pem" {
			t.Fatalf("got %q, want %q", got, "exported_item.pem")
		}
	})
}

func TestReadFile(t *testing.T) {
	t.Run("reads existing file", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "data.txt")
		want := []byte("hello world")
		if err := os.WriteFile(file, want, 0o600); err != nil {
			t.Fatalf("failed to create file: %v", err)
		}

		got, err := ReadFile(file)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != string(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("missing file returns error", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := ReadFile(filepath.Join(dir, "does-not-exist.txt")); err == nil {
			t.Fatal("expected error for missing file")
		}
	})
}

func TestTruncateHex(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, "empty"},
		{"empty non-nil", []byte{}, "empty"},
		{"short", []byte{0x01, 0x02, 0x03}, "010203"},
		{"exactly 16 bytes", bytes.Repeat([]byte{0xAB}, 16), "abababababababababababababababab"},
		{"longer than 16 bytes", bytes.Repeat([]byte{0xAB}, 20), "abababababababababababababababab"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := TruncateHex(tt.in)
			if got != tt.want {
				t.Fatalf("TruncateHex(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestFormatFingerprint(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, ""},
		{"single", []byte{0x01}, "01"},
		{"multiple", []byte{0xAA, 0xBB, 0xCC}, "AA:BB:CC"},
		{"pads single digit", []byte{0x0F, 0x00}, "0F:00"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatFingerprint(tt.in)
			if got != tt.want {
				t.Fatalf("FormatFingerprint(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
