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

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "payload" {
		t.Fatalf("copied content = %q, %v", data, err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("copied mode = %o, want 0600", info.Mode().Perm())
	}

	if err := copyFile(src, dst); err == nil {
		t.Fatal("copyFile over existing destination error = nil")
	}
	if err := copyFile(filepath.Join(dir, "missing"), filepath.Join(dir, "dst2")); err == nil {
		t.Fatal("copyFile missing source error = nil")
	}
}

func TestSamePathAndSyncFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !samePath(path, path) {
		t.Fatal("samePath identical strings = false")
	}
	if !samePath(path, filepath.Join(dir, ".", "file")) {
		t.Fatal("samePath equivalent paths = false")
	}
	if samePath(path, filepath.Join(dir, "other")) {
		t.Fatal("samePath distinct paths = true")
	}
	if err := syncFile(path); err != nil {
		t.Fatalf("syncFile: %v", err)
	}
	if err := syncFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("syncFile missing error = nil")
	}
}

func TestValidateBackupEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if err := ValidateBackup(""); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("empty path error = %v, want ErrInvalidBackup", err)
	}
	if err := ValidateBackup(filepath.Join(dir, "missing")); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("missing backup error = %v, want ErrBackupNotFound", err)
	}
	if err := ValidateBackup(dir); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("directory backup error = %v, want ErrInvalidBackup", err)
	}

	open := filepath.Join(dir, "pkit.db.bak-open")
	if err := os.WriteFile(open, []byte("not sqlite"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBackup(open); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("open permissions error = %v, want ErrInvalidBackup", err)
	}
	if err := os.Chmod(open, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBackup(open); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("corrupt backup error = %v, want ErrInvalidBackup", err)
	}
}

func TestBackupRejectsInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	if err := Backup("", ""); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("empty paths error = %v, want ErrInvalidBackup", err)
	}
	if err := Backup(filepath.Join(dir, "missing"), filepath.Join(dir, "out")); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("missing source error = %v, want ErrBackupNotFound", err)
	}
	src := filepath.Join(dir, "src.db")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Backup(dir, filepath.Join(dir, "out")); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("directory source error = %v, want ErrInvalidBackup", err)
	}
	if err := Backup(src, src); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("same source/dest error = %v, want ErrInvalidBackup", err)
	}
	if err := Backup(src, filepath.Join(dir, "missing-dir", "out")); err == nil {
		t.Fatal("missing destination directory error = nil")
	}
}

func TestDeleteBackupEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if err := DeleteBackup("", ""); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("empty args error = %v, want ErrInvalidBackup", err)
	}
	if err := DeleteBackup(dir, filepath.Join(dir, "pkit.db.bak-missing")); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("missing backup error = %v, want ErrBackupNotFound", err)
	}
	sub := filepath.Join(dir, "pkit.db.bak-dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBackup(dir, sub); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("directory target error = %v, want ErrInvalidBackup", err)
	}
}
