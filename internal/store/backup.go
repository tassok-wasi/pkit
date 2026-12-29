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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

var (
	// ErrBackupNotFound indicates the requested backup file does not exist.
	ErrBackupNotFound = errors.New("backup not found")
	// ErrInvalidBackup indicates the file is not a usable pkit database backup.
	ErrInvalidBackup = errors.New("invalid backup")
	// ErrUnsupportedSchema indicates the backup schema is newer than this binary.
	ErrUnsupportedSchema = errors.New("unsupported backup schema version")
	// ErrIntegrityCheckFailed indicates SQLite integrity or foreign-key checks failed.
	ErrIntegrityCheckFailed = errors.New("database integrity check failed")
)

// BackupInfo describes a backup file on disk.
type BackupInfo struct {
	Name       string    `json:"name"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
}

// SchemaState describes the database schema and location.
type SchemaState struct {
	Path         string
	UserVersion  int
	GooseVersion int64
}

const backupNamePrefix = "pkit.db.bak-"

// DefaultBackupPath returns a unique timestamped backup path next to dbPath.
func DefaultBackupPath(dbPath string) string {
	base := fmt.Sprintf("%s.bak-%s", dbPath, time.Now().UTC().Format("20060102T150405Z"))
	candidate := base
	for suffix := 1; ; suffix++ {
		_, err := os.Stat(candidate)
		if os.IsNotExist(err) || err != nil {
			return candidate
		}
		candidate = fmt.Sprintf("%s-%d", base, suffix)
	}
}

// Backup creates a consistent SQLite backup at destPath with 0600 permissions.
func Backup(dbPath, destPath string) error {
	if dbPath == "" || destPath == "" {
		return fmt.Errorf("%w: source and destination paths are required", ErrInvalidBackup)
	}
	srcInfo, err := os.Stat(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: database file does not exist", ErrBackupNotFound)
		}
		return fmt.Errorf("failed to stat database file: %w", err)
	}
	if !srcInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: database path is not a regular file", ErrInvalidBackup)
	}
	if samePath(dbPath, destPath) {
		return fmt.Errorf("%w: backup destination must differ from source database", ErrInvalidBackup)
	}

	destDir := filepath.Dir(destPath)
	if info, err := os.Stat(destDir); err != nil || !info.IsDir() {
		if err != nil {
			return fmt.Errorf("backup destination directory is unavailable: %w", err)
		}
		return fmt.Errorf("%w: backup destination is not a directory", ErrInvalidBackup)
	}

	tmpFile, err := os.CreateTemp(destDir, ".pkit-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create backup temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to close backup temp file: %w", err)
	}
	if err := os.Remove(tmpPath); err != nil {
		return fmt.Errorf("failed to prepare backup temp file: %w", err)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	db, err := sql.Open("sqlite", sqliteDSN(dbPath, false))
	if err != nil {
		return fmt.Errorf("failed to open database for backup: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if err := db.Ping(); err != nil {
		return fmt.Errorf("failed to connect to database for backup: %w", err)
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("failed to checkpoint database before backup: %w", err)
	}
	if _, err := db.Exec("VACUUM INTO ?", tmpPath); err != nil {
		return fmt.Errorf("failed to create consistent database backup: %w", err)
	}

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("failed to secure backup file: %w", err)
	}
	if err := syncFile(tmpPath); err != nil {
		return fmt.Errorf("failed to sync backup file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("failed to write backup file: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("failed to secure backup file: %w", err)
	}
	return nil
}

// ListBackups lists files matching pkit.db.bak-* in dbDir, newest first.
func ListBackups(dbDir string) ([]BackupInfo, error) {
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: backup directory does not exist", ErrBackupNotFound)
		}
		return nil, fmt.Errorf("failed to read backup directory: %w", err)
	}

	backups := make([]BackupInfo, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), backupNamePrefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("failed to stat backup %s: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		backups = append(backups, BackupInfo{
			Name:       entry.Name(),
			Path:       filepath.Join(dbDir, entry.Name()),
			Size:       info.Size(),
			ModifiedAt: info.ModTime(),
		})
	}
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].ModifiedAt.Equal(backups[j].ModifiedAt) {
			return backups[i].Name > backups[j].Name
		}
		return backups[i].ModifiedAt.After(backups[j].ModifiedAt)
	})
	return backups, nil
}

// DeleteBackup removes a single backup file located in dbDir. Only regular
// files whose name matches the pkit backup prefix are removable.
func DeleteBackup(dbDir, backupPath string) error {
	if dbDir == "" || backupPath == "" {
		return fmt.Errorf("%w: backup directory and path are required", ErrInvalidBackup)
	}
	dirAbs, err := filepath.Abs(dbDir)
	if err != nil {
		return fmt.Errorf("failed to resolve backup directory: %w", err)
	}
	targetAbs, err := filepath.Abs(backupPath)
	if err != nil {
		return fmt.Errorf("failed to resolve backup path: %w", err)
	}
	if filepath.Dir(targetAbs) != dirAbs {
		return fmt.Errorf("%w: backup path is outside the keystore directory", ErrInvalidBackup)
	}
	if !strings.HasPrefix(filepath.Base(targetAbs), backupNamePrefix) {
		return fmt.Errorf("%w: file is not a pkit backup", ErrInvalidBackup)
	}
	info, err := os.Lstat(targetAbs)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %s", ErrBackupNotFound, targetAbs)
		}
		return fmt.Errorf("failed to stat backup file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: backup path is not a regular file", ErrInvalidBackup)
	}
	if err := os.Remove(targetAbs); err != nil {
		return fmt.Errorf("failed to delete backup file: %w", err)
	}
	return nil
}

// ValidateBackup checks that backupPath is a readable, valid pkit SQLite
// backup with acceptable permissions and a supported schema version.
func ValidateBackup(backupPath string) error {
	if backupPath == "" {
		return fmt.Errorf("%w: backup path is required", ErrInvalidBackup)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %s", ErrBackupNotFound, backupPath)
		}
		return fmt.Errorf("failed to stat backup file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: backup path is not a regular file", ErrInvalidBackup)
	}
	// Windows does not expose POSIX permission bits through FileInfo.Mode;
	// os.Chmod(0600) only toggles the read-only attribute there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: backup file permissions are too open (%o), expected 0600", ErrInvalidBackup, info.Mode().Perm())
	}

	db, err := sql.Open("sqlite", sqliteDSN(backupPath, true))
	if err != nil {
		return fmt.Errorf("%w: failed to open backup: %v", ErrInvalidBackup, err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		return fmt.Errorf("%w: failed to open backup: %v", ErrInvalidBackup, err)
	}
	if err := CheckIntegrity(db); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("%w: failed to read backup schema version: %v", ErrInvalidBackup, err)
	}
	if version <= 0 {
		return fmt.Errorf("%w: backup is missing a pkit schema version", ErrInvalidBackup)
	}
	if version > SchemaVersion {
		return fmt.Errorf("%w: backup schema version %d is newer than supported version %d", ErrUnsupportedSchema, version, SchemaVersion)
	}

	requiredTables := []string{"keys", "certificates", "csrs", "crls", "settings", "goose_db_version"}
	for _, table := range requiredTables {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&count); err != nil {
			return fmt.Errorf("%w: failed to inspect backup schema: %v", ErrInvalidBackup, err)
		}
		if count == 0 {
			return fmt.Errorf("%w: backup is missing required table %q", ErrInvalidBackup, table)
		}
	}
	return nil
}

// RestoreBackup validates backupPath, creates a safety backup of the current
// database when present, and atomically replaces dbPath. It returns the path
// of the safety backup, if one was created.
func RestoreBackup(backupPath, dbPath string) (string, error) {
	if dbPath == "" {
		return "", fmt.Errorf("%w: database path is required", ErrInvalidBackup)
	}
	if err := ValidateBackup(backupPath); err != nil {
		return "", err
	}
	if samePath(backupPath, dbPath) {
		return "", fmt.Errorf("%w: backup path must differ from database path", ErrInvalidBackup)
	}

	var safetyBackup string
	if info, err := os.Stat(dbPath); err == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("current database path is not a regular file")
		}
		safetyBackup = DefaultBackupPath(dbPath)
		if err := Backup(dbPath, safetyBackup); err != nil {
			// Still allow restoring a corrupt current database by falling back to
			// a raw copy of the existing file, preserving it as a safety backup.
			_ = os.Remove(safetyBackup)
			safetyBackup = DefaultBackupPath(dbPath)
			if copyErr := copyFile(dbPath, safetyBackup); copyErr != nil {
				return "", fmt.Errorf("failed to create safety backup before restore: %v (fallback copy: %v)", err, copyErr)
			}
			if chmodErr := os.Chmod(safetyBackup, 0o600); chmodErr != nil {
				return "", fmt.Errorf("failed to secure safety backup: %w", chmodErr)
			}
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to stat current database: %w", err)
	}

	parent := filepath.Dir(dbPath)
	tmpFile, err := os.CreateTemp(parent, ".pkit-restore-*.tmp")
	if err != nil {
		return "", fmt.Errorf("failed to create restore temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	src, err := os.Open(backupPath)
	if err != nil {
		return "", fmt.Errorf("failed to open backup for restore: %w", err)
	}
	defer src.Close()
	if err := tmpFile.Chmod(0o600); err != nil {
		return "", fmt.Errorf("failed to secure restore temp file: %w", err)
	}
	if _, err := io.Copy(tmpFile, src); err != nil {
		return "", fmt.Errorf("failed to copy backup for restore: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return "", fmt.Errorf("failed to sync restore file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("failed to close restore file: %w", err)
	}
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return "", fmt.Errorf("failed to replace database with backup: %w", err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		return "", fmt.Errorf("failed to secure restored database: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.Remove(dbPath + suffix); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("failed to remove stale database file %s: %w", dbPath+suffix, err)
		}
	}
	return safetyBackup, nil
}

// CheckIntegrity runs SQLite integrity and foreign-key checks.
func CheckIntegrity(db *sql.DB) error {
	rows, err := db.Query("PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	defer rows.Close()
	var integrityProblems []string
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
		}
		if !strings.EqualFold(result, "ok") {
			integrityProblems = append(integrityProblems, result)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	if len(integrityProblems) > 0 {
		return fmt.Errorf("%w: %s", ErrIntegrityCheckFailed, strings.Join(integrityProblems, "; "))
	}

	fkRows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	defer fkRows.Close()
	var violationCount int
	var firstViolation string
	for fkRows.Next() {
		var table string
		var rowID sql.NullInt64
		var parent sql.NullString
		var fkid int64
		if err := fkRows.Scan(&table, &rowID, &parent, &fkid); err != nil {
			return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
		}
		violationCount++
		if firstViolation == "" {
			firstViolation = fmt.Sprintf("table=%s rowid=%v parent=%v fkid=%d", table, rowID, parent, fkid)
		}
	}
	if err := fkRows.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	if violationCount > 0 {
		return fmt.Errorf("%w: %d foreign key violation(s), first: %s", ErrIntegrityCheckFailed, violationCount, firstViolation)
	}
	return nil
}

// SchemaInfo returns the database path, user_version, and latest applied goose
// migration version.
func SchemaInfo(db *sql.DB) (SchemaState, error) {
	var info SchemaState

	rows, err := db.Query("PRAGMA database_list")
	if err != nil {
		return SchemaState{}, fmt.Errorf("failed to read database path: %w", err)
	}
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			rows.Close()
			return SchemaState{}, fmt.Errorf("failed to read database path: %w", err)
		}
		if name == "main" {
			info.Path = file
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return SchemaState{}, fmt.Errorf("failed to read database path: %w", err)
	}
	rows.Close()

	if err := db.QueryRow("PRAGMA user_version").Scan(&info.UserVersion); err != nil {
		return SchemaState{}, fmt.Errorf("failed to read database schema version: %w", err)
	}
	if err := db.QueryRow("SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1").Scan(&info.GooseVersion); err != nil {
		return SchemaState{}, fmt.Errorf("failed to read goose schema version: %w", err)
	}
	return info, nil
}

func samePath(a, b string) bool {
	if a == b {
		return true
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && absA == absB {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
