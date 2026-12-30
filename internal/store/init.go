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
	"log"
	"os"
	"path/filepath"
)

// InitializeDB handles creating the folder, the file, and applying migrations.
// The dbDir is treated as pkit's dedicated data directory and is secured to
// 0700.
func InitializeDB(dbDir string) error {
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}
	if err := os.Chmod(dbDir, 0o700); err != nil {
		return fmt.Errorf("failed to secure database directory: %w", err)
	}
	return initializeDBAt(filepath.Join(dbDir, "pkit.db"))
}

// InitializeDBPath creates the parent directory when needed and initializes the
// database file at the exact dbPath. Existing parent directories are not
// chmodded because dbPath may point into a shared directory such as /tmp or a
// project directory.
func InitializeDBPath(dbPath string) error {
	dbDir := filepath.Dir(dbPath)
	_, statErr := os.Stat(dbDir)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
		if err := os.Chmod(dbDir, 0o700); err != nil {
			return fmt.Errorf("failed to secure database directory: %w", err)
		}
	} else if statErr != nil {
		return fmt.Errorf("failed to inspect database directory: %w", statErr)
	}
	return initializeDBAt(dbPath)
}

func initializeDBAt(dbPath string) error {
	fmt.Printf("Initializing database at: %s\n", dbPath)

	db, err := sql.Open("sqlite", sqliteDSN(dbPath, false))
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		return fmt.Errorf("failed to reach database: %w", err)
	}

	if err := Migrate(db, dbPath); err != nil {
		return fmt.Errorf("failed to initialize database schema: %w", err)
	}
	if err := secureDBFiles(dbPath); err != nil {
		return err
	}

	log.Println("Success: Database structures successfully populated!")
	return nil
}
