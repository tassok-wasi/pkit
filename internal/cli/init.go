// Copyright 2026 Tassok Imam Wasiy

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"

	_ "github.com/mattn/go-sqlite3"
)

type InitCmd struct{}

func (ic *InitCmd) Run(ctx context.Context) error {
	p := ui.FromContext(ctx)
	homDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to find user home directory: %w", err)
	}

	appDataPath := filepath.Join(homDir, ".pkit")
	dbPath := filepath.Join(appDataPath, "pkit.db")
	initCtx := context.Background()

	if _, err := os.Stat(dbPath); err == nil {
		connection, err := store.GetConnection(dbPath)
		if err != nil {
			return fmt.Errorf("failed to open existing database: %w", err)
		}
		defer connection.Close()

		svc := service.New(connection, sqlc.New(connection))
		initialized, err := svc.IsKeystoreInitialized(initCtx)
		if err != nil {
			return err
		}
		if initialized {
			return fmt.Errorf("application is already initialized. Use 'pkit' commands directly")
		}

		p.Info("Database exists but keystore encryption is not initialized. Setting up encryption...")
		password, err := auth.ReadNewPassword()
		if err != nil {
			return err
		}
		if err := svc.InitializeKeystore(initCtx, password); err != nil {
			return err
		}
		p.Success("Application initialized successfully!")
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect database path: %w", err)
	}

	p.Info("Initializing database at: %s", appDataPath)
	if err := store.InitializeDB(appDataPath); err != nil {
		return fmt.Errorf("Initialization failed: %w", err)
	}

	connection, err := store.GetConnection(dbPath)
	if err != nil {
		return fmt.Errorf("failed to open initialized database: %w", err)
	}
	defer connection.Close()

	password, err := auth.ReadNewPassword()
	if err != nil {
		return err
	}
	svc := service.New(connection, sqlc.New(connection))
	if err := svc.InitializeKeystore(initCtx, password); err != nil {
		return err
	}

	p.Success("Application initialized successfully!")
	return nil
}
