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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/pressly/goose/v3"
)

// Migrate applies all pending goose migrations to db. A backup of the database
// file is written before upgrading an existing database.
func Migrate(db *sql.DB, dbPath string) error {
	if err := goose.SetDialect("sqlite3"); err != nil {
		return fmt.Errorf("failed to configure goose dialect: %w", err)
	}
	goose.SetBaseFS(Migrations)
	goose.SetLogger(goose.NopLogger())

	var userVersion int
	if err := db.QueryRow("PRAGMA user_version").Scan(&userVersion); err != nil {
		return fmt.Errorf("failed to read database schema version: %w", err)
	}
	if userVersion > SchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d; update pkit", userVersion, SchemaVersion)
	}

	if dbPath != "" && userVersion > 0 && userVersion < SchemaVersion {
		if _, err := os.Stat(dbPath); err == nil {
			if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				return fmt.Errorf("failed to checkpoint database before backup: %w", err)
			}
			backupPath := DefaultBackupPath(dbPath)
			if err := copyFile(dbPath, backupPath); err != nil {
				return fmt.Errorf("failed to back up database before migration: %w", err)
			}
		}
	}

	if err := goose.Up(db, "migrations"); err != nil {
		return fmt.Errorf("failed to apply database migrations: %w", err)
	}

	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", SchemaVersion)); err != nil {
		return fmt.Errorf("failed to update database schema version: %w", err)
	}
	// Schema v8 normalized legacy VAULT_* audit names and changed the event
	// vocabulary; rebuild the pre-release audit hash chain so existing history
	// remains verifiable after the upgrade.
	if userVersion > 0 && userVersion < 8 {
		if err := rebuildAuditHashChain(db); err != nil {
			return fmt.Errorf("failed to rebuild audit hash chain during migration: %w", err)
		}
	}
	return nil
}

func computeAuditHash(prevHash, eventType, entityType, entityID, actor, source, details string) string {
	h := sha256.New()
	for _, part := range []string{prevHash, eventType, entityType, entityID, actor, source, details} {
		_, _ = fmt.Fprintf(h, "%d:%s|", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func rebuildAuditHashChain(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, event_type, COALESCE(entity_type, ''), COALESCE(entity_id, ''), COALESCE(actor, ''), COALESCE(source, ''), COALESCE(details, '') FROM audit_events ORDER BY rowid ASC`)
	if err != nil {
		return err
	}
	type auditRow struct {
		id, eventType, entityType, entityID, actor, source, details string
	}
	var events []auditRow
	for rows.Next() {
		var rec auditRow
		if err := rows.Scan(&rec.id, &rec.eventType, &rec.entityType, &rec.entityID, &rec.actor, &rec.source, &rec.details); err != nil {
			rows.Close()
			return err
		}
		events = append(events, rec)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	prevHash := ""
	for _, rec := range events {
		eventHash := computeAuditHash(prevHash, rec.eventType, rec.entityType, rec.entityID, rec.actor, rec.source, rec.details)
		var prevParam any
		if prevHash != "" {
			prevParam = prevHash
		}
		if _, err := tx.Exec(`UPDATE audit_events SET prev_hash = ?, event_hash = ? WHERE id = ?`, prevParam, eventHash, rec.id); err != nil {
			return err
		}
		prevHash = eventHash
	}
	return tx.Commit()
}

func copyFile(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(dst)
		}
	}()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
