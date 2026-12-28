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

func TestDeleteBackup(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	backupPath := filepath.Join(tmpDir, "pkit.db.bak-delete-test")
	if err := Backup(dbPath, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	if err := DeleteBackup(tmpDir, backupPath); err != nil {
		t.Fatalf("DeleteBackup: %v", err)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("backup still exists after delete: %v", err)
	}
	if err := DeleteBackup(tmpDir, backupPath); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("DeleteBackup missing error = %v, want ErrBackupNotFound", err)
	}
}

func TestDeleteBackupRejectsUnsafeTargets(t *testing.T) {
	tmpDir := t.TempDir()
	otherDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")

	if err := DeleteBackup(tmpDir, dbPath); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("DeleteBackup active db error = %v, want ErrInvalidBackup", err)
	}
	backupPath := filepath.Join(tmpDir, "pkit.db.bak-unsafe")
	if err := Backup(dbPath, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	outsidePath := filepath.Join(otherDir, "pkit.db.bak-outside")
	if err := os.Rename(backupPath, outsidePath); err != nil {
		t.Fatalf("move backup outside: %v", err)
	}
	if err := DeleteBackup(tmpDir, outsidePath); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("DeleteBackup outside error = %v, want ErrInvalidBackup", err)
	}
	if _, err := os.Stat(outsidePath); err != nil {
		t.Fatalf("outside file should not be removed: %v", err)
	}
}
