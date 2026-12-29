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

package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

// VaultInfo describes the open vault database and encryption state.
type VaultInfo struct {
	DBPath           string    `json:"db_path"`
	SchemaVersion    int       `json:"schema_version"`
	GooseVersion     int64     `json:"goose_version"`
	VaultInitialized bool      `json:"vault_initialized"`
	BackupCount      int       `json:"backup_count"`
	SizeBytes        int64     `json:"size_bytes"`
	ModifiedAt       time.Time `json:"modified_at"`
}

// RestoreResult reports which backup was restored and where the previous
// database was preserved.
type RestoreResult struct {
	RestoredFrom string `json:"restored_from"`
	SafetyBackup string `json:"safety_backup"`
}

func (s *Service) vaultDBPath() (string, error) {
	info, err := store.SchemaInfo(s.db)
	if err != nil {
		return "", pkgerr.Internal(err, "failed to read vault database info")
	}
	if info.Path == "" {
		return "", pkgerr.Validation("vault is not backed by a database file")
	}
	return info.Path, nil
}

func mapBackupError(action string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrBackupNotFound):
		return pkgerr.Wrap(pkgerr.KindNotFound, err, "backup file not found")
	case errors.Is(err, store.ErrUnsupportedSchema):
		return pkgerr.Wrap(pkgerr.KindValidation, err, "unsupported backup: %s", err.Error())
	case errors.Is(err, store.ErrInvalidBackup):
		return pkgerr.Wrap(pkgerr.KindValidation, err, "invalid backup: %s", err.Error())
	case errors.Is(err, store.ErrIntegrityCheckFailed):
		return pkgerr.Wrap(pkgerr.KindValidation, err, "database integrity check failed: %s", err.Error())
	default:
		return pkgerr.Wrap(pkgerr.KindInternal, err, "failed to %s", action)
	}
}

func (s *Service) vaultInfoUnlocked(ctx context.Context) (VaultInfo, error) {
	schema, err := store.SchemaInfo(s.db)
	if err != nil {
		return VaultInfo{}, pkgerr.Internal(err, "failed to read vault database info")
	}
	initialized, err := s.IsVaultInitialized(ctx)
	if err != nil {
		return VaultInfo{}, err
	}
	info := VaultInfo{
		DBPath:           schema.Path,
		SchemaVersion:    schema.UserVersion,
		VaultInitialized: initialized,
		GooseVersion:     schema.GooseVersion,
	}
	if schema.Path != "" {
		if fileInfo, err := os.Stat(schema.Path); err == nil {
			info.SizeBytes = fileInfo.Size()
			info.ModifiedAt = fileInfo.ModTime()
		}
		if backups, err := store.ListBackups(filepath.Dir(schema.Path)); err == nil {
			info.BackupCount = len(backups)
		}
	}
	return info, nil
}

// VaultInfo returns metadata about the open database and vault encryption.
func (s *Service) VaultInfo(ctx context.Context) (VaultInfo, error) {
	return s.vaultInfoUnlocked(ctx)
}

// BackupNow creates a backup of the current vault database. When destPath is
// empty, a timestamped backup is written next to the database.
func (s *Service) BackupNow(ctx context.Context, destPath string) (store.BackupInfo, error) {
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return store.BackupInfo{}, err
	}
	if destPath == "" {
		destPath = store.DefaultBackupPath(dbPath)
	}
	if err := store.Backup(dbPath, destPath); err != nil {
		return store.BackupInfo{}, mapBackupError("back up vault database", err)
	}
	info, err := os.Stat(destPath)
	if err != nil {
		return store.BackupInfo{}, pkgerr.Internal(err, "failed to inspect created backup")
	}
	s.audit(ctx, "VAULT_BACKED_UP", "vault", "", map[string]any{"path": destPath})
	logger.Debug("vault backed up", "path", destPath)
	return store.BackupInfo{
		Name:       filepath.Base(destPath),
		Path:       destPath,
		Size:       info.Size(),
		ModifiedAt: info.ModTime(),
	}, nil
}

// ListBackups lists backups stored next to the vault database, newest first.
func (s *Service) ListBackups(ctx context.Context) ([]store.BackupInfo, error) {
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return nil, err
	}
	backups, err := store.ListBackups(filepath.Dir(dbPath))
	if err != nil {
		return nil, mapBackupError("list vault backups", err)
	}
	return backups, nil
}

func resolveBackupPath(dbPath, backupPath string) string {
	if backupPath != "" && filepath.Base(backupPath) == backupPath {
		return filepath.Join(filepath.Dir(dbPath), backupPath)
	}
	return backupPath
}

// DeleteBackup deletes one backup from the vault backup directory.
func (s *Service) DeleteBackup(ctx context.Context, backupPath string) error {
	if backupPath == "" {
		return pkgerr.Validation("backup path cannot be empty")
	}
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return err
	}
	resolved := resolveBackupPath(dbPath, backupPath)
	if err := store.DeleteBackup(filepath.Dir(dbPath), resolved); err != nil {
		return mapBackupError("delete vault backup", err)
	}
	s.audit(ctx, "VAULT_BACKUP_DELETED", "vault", "", map[string]any{"path": resolved})
	logger.Debug("vault backup deleted", "path", resolved)
	return nil
}

// DeleteBackups deletes the explicitly selected backups from the vault backup
// directory.
func (s *Service) DeleteBackups(ctx context.Context, backupPaths []string) error {
	if len(backupPaths) == 0 {
		return pkgerr.Validation("no backups selected")
	}
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return err
	}
	if err := s.deleteBackups(ctx, dbPath, backupPaths, map[string]any{"requested": len(backupPaths)}); err != nil {
		return err
	}
	return nil
}

// DeleteAllBackups deletes every backup in the vault backup directory.
func (s *Service) DeleteAllBackups(ctx context.Context) error {
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return err
	}
	backups, err := store.ListBackups(filepath.Dir(dbPath))
	if err != nil {
		if errors.Is(err, store.ErrBackupNotFound) {
			return nil
		}
		return mapBackupError("list vault backups", err)
	}
	if len(backups) == 0 {
		return nil
	}
	paths := make([]string, 0, len(backups))
	for _, backup := range backups {
		paths = append(paths, backup.Path)
	}
	return s.deleteBackups(ctx, dbPath, paths, map[string]any{"all": true, "requested": len(paths)})
}

func (s *Service) deleteBackups(ctx context.Context, dbPath string, backupPaths []string, details map[string]any) error {
	dbDir := filepath.Dir(dbPath)
	deleted := make([]string, 0, len(backupPaths))
	var firstErr error
	for _, backupPath := range backupPaths {
		if backupPath == "" {
			if firstErr == nil {
				firstErr = pkgerr.Validation("backup path cannot be empty")
			}
			continue
		}
		resolved := resolveBackupPath(dbPath, backupPath)
		if err := store.DeleteBackup(dbDir, resolved); err != nil {
			if firstErr == nil {
				firstErr = mapBackupError("delete vault backup", err)
			}
			continue
		}
		deleted = append(deleted, resolved)
	}
	if len(deleted) > 0 {
		details["deleted"] = deleted
		details["count"] = len(deleted)
		s.audit(ctx, "VAULT_BACKUPS_DELETED", "vault", "", details)
		logger.Debug("vault backups deleted", "count", len(deleted))
	}
	return firstErr
}

// CheckIntegrity runs SQLite integrity and foreign-key checks on the open
// vault database and records an audit event.
func (s *Service) CheckIntegrity(ctx context.Context) error {
	if err := store.CheckIntegrity(s.db); err != nil {
		if errors.Is(err, store.ErrIntegrityCheckFailed) {
			s.audit(ctx, "VAULT_INTEGRITY_CHECKED", "vault", "", map[string]any{"ok": false})
			return mapBackupError("check vault integrity", err)
		}
		return pkgerr.Internal(err, "failed to check vault integrity")
	}
	s.audit(ctx, "VAULT_INTEGRITY_CHECKED", "vault", "", map[string]any{"ok": true})
	return nil
}

// RestoreBackup validates backupPath, closes the active database connection,
// restores the backup with a safety backup of the current database, reopens
// the connection, and locks the vault so it must be unlocked again.
func (s *Service) RestoreBackup(ctx context.Context, backupPath string) (RestoreResult, error) {
	dbPath, err := s.vaultDBPath()
	if err != nil {
		return RestoreResult{}, err
	}
	resolved := resolveBackupPath(dbPath, backupPath)
	if err := store.ValidateBackup(resolved); err != nil {
		return RestoreResult{}, mapBackupError("restore vault backup", err)
	}

	if err := s.db.Close(); err != nil {
		return RestoreResult{}, pkgerr.Internal(err, "failed to close database before restore")
	}

	safetyBackup, restoreErr := store.RestoreBackup(resolved, dbPath)

	newDB, openErr := store.GetConnection(dbPath)
	if openErr != nil {
		return RestoreResult{}, pkgerr.Internal(openErr, "failed to reopen database after restore")
	}
	s.db = newDB
	s.q = sqlc.New(newDB)

	if restoreErr != nil {
		return RestoreResult{}, mapBackupError("restore vault backup", restoreErr)
	}

	// The restored database may carry a different wrapped DEK, so require a
	// fresh unlock before any private-key operations.
	s.LockVault()
	s.audit(ctx, "VAULT_RESTORED", "vault", "", map[string]any{
		"backup":        resolved,
		"safety_backup": safetyBackup,
	})
	logger.Debug("vault restored", "backup", resolved, "safety_backup", safetyBackup)
	return RestoreResult{RestoredFrom: resolved, SafetyBackup: safetyBackup}, nil
}
