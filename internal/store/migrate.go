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
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
