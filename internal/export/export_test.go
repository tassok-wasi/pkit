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

package export

import (
	"os"
	"path/filepath"
	"testing"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "export.pem")
	if err := WriteFile(path, []byte("first"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
	if err := WriteFile(path, []byte("second"), 0o644); err != nil {
		t.Fatalf("overwrite WriteFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Fatalf("content = %q, want second", data)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode after overwrite = %o, want 0644", info.Mode().Perm())
	}
}

func TestWriteFileFailurePreservesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	err := WriteFile(target, []byte("data"), 0o600)
	if err == nil {
		t.Fatal("WriteFile over directory error = nil, want error")
	}
	if !pkgerr.IsKind(err, pkgerr.KindInternal) {
		t.Fatalf("error kind = %v, want internal", err)
	}
	if info, statErr := os.Stat(target); statErr != nil || !info.IsDir() {
		t.Fatalf("existing target was removed or changed: %v", statErr)
	}
}

func TestWriteArtifact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.bin")
	artifact := Artifact{Filename: "out.bin", Content: []byte("payload"), Mode: 0o640, Format: "pem"}
	if err := Write(path, artifact); err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "payload" {
		t.Fatalf("content = %q", data)
	}
}

func TestResolvePath(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.pem")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"empty uses default", "", "default.pem"},
		{"existing file kept", existing, existing},
		{"existing dir gets default", dir, filepath.Join(dir, "default.pem")},
		{"trailing slash gets default", filepath.Join(dir, "sub") + "/", filepath.Join(dir, "sub", "default.pem")},
		{"no extension gets default", filepath.Join(dir, "noext"), filepath.Join(dir, "noext", "default.pem")},
		{"explicit file kept", filepath.Join(dir, "custom.crt"), filepath.Join(dir, "custom.crt")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePath(tc.input, "default.pem")
			if err != nil {
				t.Fatalf("ResolvePath: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ResolvePath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestResolveKeyPaths(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := ResolveKeyPaths("", "key_private.pem", "key_public.pem")
	if err != nil || priv != "key_private.pem" || pub != "key_public.pem" {
		t.Fatalf("empty input = %q, %q, %v", priv, pub, err)
	}
	priv, pub, err = ResolveKeyPaths(dir, "key_private.pem", "key_public.pem")
	if err != nil {
		t.Fatal(err)
	}
	if priv != filepath.Join(dir, "key_private.pem") || pub != filepath.Join(dir, "key_public.pem") {
		t.Fatalf("dir input = %q, %q", priv, pub)
	}
	base := filepath.Join(dir, "mykey.pem")
	priv, pub, err = ResolveKeyPaths(base, "key_private.pem", "key_public.pem")
	if err != nil {
		t.Fatal(err)
	}
	if priv != filepath.Join(dir, "mykey_private_key.pem") || pub != filepath.Join(dir, "mykey_public_key.pem") {
		t.Fatalf("file input = %q, %q", priv, pub)
	}
}

func TestDefaultFilename(t *testing.T) {
	got := DefaultFilename("My Cert/../Name", ".pem")
	if got != "my certname.pem" {
		t.Fatalf("DefaultFilename = %q", got)
	}
	if got := DefaultFilename("", ".pem"); got != "exported_item.pem" {
		t.Fatalf("empty DefaultFilename = %q", got)
	}
}
