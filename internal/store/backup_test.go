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
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupRestoreAndIntegrity(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")

	db, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	if err := CheckIntegrity(db); err != nil {
		t.Fatalf("CheckIntegrity fresh db: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO settings (key, value) VALUES ('test.key', 'original')`); err != nil {
		t.Fatalf("insert setting: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	backupPath := filepath.Join(tmpDir, "pkit.db.bak-backup-test")
	if err := Backup(dbPath, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup permissions = %o, want 600", info.Mode().Perm())
	}
	if err := ValidateBackup(backupPath); err != nil {
		t.Fatalf("ValidateBackup: %v", err)
	}

	// Mutate current database after backup.
	db, err = GetConnection(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	if _, err := db.Exec(`UPDATE settings SET value = 'mutated' WHERE key = 'test.key'`); err != nil {
		t.Fatalf("update setting: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close mutated db: %v", err)
	}

	safetyPath, err := RestoreBackup(backupPath, dbPath)
	if err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if safetyPath == "" {
		t.Fatal("expected safety backup path")
	}
	if _, err := os.Stat(safetyPath); err != nil {
		t.Fatalf("safety backup missing: %v", err)
	}

	restored, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	defer restored.Close()
	if err := CheckIntegrity(restored); err != nil {
		t.Fatalf("CheckIntegrity restored: %v", err)
	}
	var value string
	if err := restored.QueryRow(`SELECT value FROM settings WHERE key = 'test.key'`).Scan(&value); err != nil {
		t.Fatalf("read restored setting: %v", err)
	}
	if value != "original" {
		t.Fatalf("restored setting = %q, want original", value)
	}

	// Safety backup preserves the mutated state from before the restore.
	safetyDB, err := sql.Open("sqlite", sqliteDSN(safetyPath, true))
	if err != nil {
		t.Fatalf("open safety backup: %v", err)
	}
	defer safetyDB.Close()
	var safetyValue string
	if err := safetyDB.QueryRow(`SELECT value FROM settings WHERE key = 'test.key'`).Scan(&safetyValue); err != nil {
		t.Fatalf("read safety setting: %v", err)
	}
	if safetyValue != "mutated" {
		t.Fatalf("safety backup setting = %q, want mutated", safetyValue)
	}

	backups, err := ListBackups(tmpDir)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	foundSafety := false
	for _, b := range backups {
		if b.Path == safetyPath {
			foundSafety = true
		}
	}
	if !foundSafety {
		t.Fatalf("ListBackups did not include safety backup %s: %+v", safetyPath, backups)
	}
}

func TestRestoreRejectsInvalidBackupAndPreservesCurrent(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	db, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO settings (key, value) VALUES ('keep.me', 'yes')`); err != nil {
		t.Fatalf("insert setting: %v", err)
	}
	db.Close()

	invalidPath := filepath.Join(tmpDir, "pkit.db.bak-invalid")
	if err := os.WriteFile(invalidPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write invalid backup: %v", err)
	}
	if _, err := RestoreBackup(invalidPath, dbPath); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("RestoreBackup invalid error = %v, want ErrInvalidBackup", err)
	}

	// No safety backup should be produced for an invalid backup (the invalid
	// file itself matches the backup naming pattern but is the only entry).
	backups, err := ListBackups(tmpDir)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	for _, b := range backups {
		if b.Path != invalidPath {
			t.Fatalf("unexpected backup created after rejected restore: %+v", b)
		}
	}

	// Current DB must remain intact and readable.
	reopened, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("reopen current db: %v", err)
	}
	defer reopened.Close()
	var value string
	if err := reopened.QueryRow(`SELECT value FROM settings WHERE key = 'keep.me'`).Scan(&value); err != nil {
		t.Fatalf("read current setting: %v", err)
	}
	if value != "yes" {
		t.Fatalf("current setting = %q, want yes", value)
	}

	// Open permissions are rejected.
	openPath := filepath.Join(tmpDir, "pkit.db.bak-open")
	if err := Backup(dbPath, openPath); err != nil {
		t.Fatalf("Backup open: %v", err)
	}
	if err := os.Chmod(openPath, 0o644); err != nil {
		t.Fatalf("chmod open backup: %v", err)
	}
	if _, err := RestoreBackup(openPath, dbPath); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("RestoreBackup open perms error = %v, want ErrInvalidBackup", err)
	}

	// Unsupported newer schema version is rejected.
	futurePath := filepath.Join(tmpDir, "pkit.db.bak-future")
	if err := Backup(dbPath, futurePath); err != nil {
		t.Fatalf("Backup future: %v", err)
	}
	futureDB, err := sql.Open("sqlite", sqliteDSN(futurePath, false))
	if err != nil {
		t.Fatalf("open future backup: %v", err)
	}
	if _, err := futureDB.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatalf("set future schema version: %v", err)
	}
	futureDB.Close()
	if _, err := RestoreBackup(futurePath, dbPath); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("RestoreBackup future error = %v, want ErrUnsupportedSchema", err)
	}
}

func TestCheckIntegrityCatchesForeignKeyViolation(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	db, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatalf("disable foreign keys: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO certificate_sans (certificate_id, kind, value) VALUES ('missing', 'DNS', 'broken.test')`); err != nil {
		t.Fatalf("insert orphan row: %v", err)
	}
	if err := CheckIntegrity(db); !errors.Is(err, ErrIntegrityCheckFailed) {
		t.Fatalf("CheckIntegrity error = %v, want ErrIntegrityCheckFailed", err)
	}
}

func TestSchemaInfo(t *testing.T) {
	tmpDir := t.TempDir()
	if err := InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	db, err := GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defer db.Close()

	info, err := SchemaInfo(db)
	if err != nil {
		t.Fatalf("SchemaInfo: %v", err)
	}
	if info.Path != dbPath {
		t.Fatalf("SchemaInfo.Path = %q, want %q", info.Path, dbPath)
	}
	if info.UserVersion != SchemaVersion {
		t.Fatalf("SchemaInfo.UserVersion = %d, want %d", info.UserVersion, SchemaVersion)
	}
	if info.GooseVersion <= 0 {
		t.Fatalf("SchemaInfo.GooseVersion = %d, want > 0", info.GooseVersion)
	}
}
